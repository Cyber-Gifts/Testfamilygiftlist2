
const { initializeApp, getApps, cert } = require("firebase-admin/app");
const { getDatabase } = require("firebase-admin/database");
const crypto = require("node:crypto");

const DB_URL = process.env.FIREBASE_DATABASE_URL;

let CHILD_CONFIG = [];

try {
  CHILD_CONFIG = JSON.parse(process.env.FAMILY_CHILDREN || "[]")
    .map(x => typeof x === "string" ? { name: x, emoji: "🎁" } : {
      name: String(x.name || "").trim(),
      emoji: String(x.emoji || "🎁")
    })
    .filter(x => x.name)
    .slice(0, 10);
} catch {
  CHILD_CONFIG = [];
}

const CHILDREN = CHILD_CONFIG.map(x => x.name);
const DEFAULT_GIFTS = [];

function getFamilyName() {
  return String(process.env.FAMILY_SURNAME || "").trim();
}

function siteKey(event) {
  const headers = event.headers || {};
  const host = headers.host || headers.Host ||
    headers["x-forwarded-host"] || process.env.URL || "";

  if (!host) throw new Error("Could not identify this Netlify site.");

  return crypto.createHash("sha256")
    .update(String(host).toLowerCase())
    .digest("hex").slice(0, 32);
}

function familyRef(event) {
  return db().ref("families/" + siteKey(event) + "/familyGiftList");
}

function db() {
  const missing = [];

  if (!process.env.FIREBASE_SERVICE_ACCOUNT)
    missing.push("FIREBASE_SERVICE_ACCOUNT");

  if (!DB_URL)
    missing.push("FIREBASE_DATABASE_URL");

  if (!process.env.FAMILY_PASSWORD)
    missing.push("FAMILY_PASSWORD");

  if (!process.env.FAMILY_SESSION_SECRET)
    missing.push("FAMILY_SESSION_SECRET");

  if (!getFamilyName())
    missing.push("FAMILY_SURNAME");

  if (!CHILD_CONFIG.length)
    missing.push("FAMILY_CHILDREN (valid JSON with at least one child)");

  if (missing.length) {
    throw new Error(
      "Missing or incomplete environment variables: " +
      missing.join(", ")
    );
  }

  if (!getApps().length) {
    let serviceAccount;

    try {
      serviceAccount = JSON.parse(
        process.env.FIREBASE_SERVICE_ACCOUNT
      );
    } catch {
      throw new Error("FIREBASE_SERVICE_ACCOUNT must be valid JSON.");
    }

    if (serviceAccount.private_key) {
      serviceAccount.private_key =
        serviceAccount.private_key.replace(/\\n/g, "\n");
    }

    initializeApp({
      credential: cert(serviceAccount),
      databaseURL: DB_URL
    });
  }

  return getDatabase();
}

function signature(payload) {
  return crypto.createHmac(
    "sha256",
    process.env.FAMILY_SESSION_SECRET
  ).update(payload).digest("base64url");
}

function makeToken(event) {
  const payload = Buffer.from(JSON.stringify({
    exp: Date.now() + 8 * 60 * 60 * 1000,
    site: siteKey(event)
  })).toString("base64url");

  return payload + "." + signature(payload);
}

function isAdmin(event) {
  const headers = event.headers || {};
  const auth = headers.authorization ||
    headers.Authorization || "";

  const token = auth.startsWith("Bearer ")
    ? auth.slice(7)
    : "";

  const parts = token.split(".");

  if (parts.length !== 2) return false;

  const expected = signature(parts[0]);
  const a = Buffer.from(parts[1]);
  const b = Buffer.from(expected);

  if (a.length !== b.length ||
      !crypto.timingSafeEqual(a, b)) return false;

  try {
    const payload = JSON.parse(
      Buffer.from(parts[0], "base64url").toString()
    );

    return payload.exp > Date.now() &&
      payload.site === siteKey(event);
  } catch {
    return false;
  }
}

function response(statusCode, body) {
  return {
    statusCode,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff"
    },
    body: JSON.stringify(body)
  };
}

function cleanText(value, max = 500) {
  return typeof value === "string"
    ? value.trim().slice(0, max)
    : "";
}

async function currentData(event) {
  const ref = familyRef(event);

  let snap = await ref.get();

  if (!snap.exists()) {
    await ref.set({
      gifts: DEFAULT_GIFTS,
      reservations: {}
    });

    snap = await ref.get();
  }

  const val = snap.val() || {};

  return {
    gifts: Array.isArray(val.gifts)
      ? val.gifts
      : DEFAULT_GIFTS,

    reservations:
      val.reservations &&
      typeof val.reservations === "object"
        ? val.reservations
        : {}
  };
}

function publicConfig() {
  return {
    familyName: getFamilyName(),
    children: CHILD_CONFIG
  };
}

exports.handler = async (event) => {
  if (event.httpMethod === "OPTIONS") {
    return {
      statusCode: 204,
      headers: {
        "access-control-allow-origin": "*",
        "access-control-allow-headers": "content-type,authorization",
        "access-control-allow-methods": "GET,POST"
      },
      body: ""
    };
  }

  if (!["GET", "POST"].includes(event.httpMethod)) {
    return response(405, {
      error: "Method not allowed"
    });
  }

  try {
    if (event.httpMethod === "GET") {
      const data = await currentData(event);
      const config = publicConfig();

      if (isAdmin(event)) {
        return response(200, {
          ...data,
          config
        });
      }

      const reserved = {};

      Object.keys(data.reservations).forEach(id => {
        if (data.reservations[id]) {
          reserved[id] = true;
        }
      });

      return response(200, {
        gifts: data.gifts,
        reservations: reserved,
        config
      });
    }

    let body;

    try {
      body = JSON.parse(event.body || "{}");
    } catch {
      return response(400, {
        error: "Invalid request"
      });
    }

    if (body.action === "login") {
      const provided = Buffer.from(
        cleanText(body.password, 200)
      );

      const actual = Buffer.from(
        process.env.FAMILY_PASSWORD || ""
      );

      if (
        provided.length !== actual.length ||
        !crypto.timingSafeEqual(provided, actual)
      ) {
        return response(401, {
          error: "That password is not correct."
        });
      }

      return response(200, {
        token: makeToken(event)
      });
    }

    if (body.action === "reserve") {
      const id = cleanText(body.id, 100);
      const name = cleanText(body.name, 80);

      if (!id || !name) {
        return response(400, {
          error: "Please provide your name."
        });
      }

      const data = await currentData(event);
      const gift = data.gifts.find(g => g.id === id);

      if (!gift) {
        return response(404, {
          error: "Gift not found."
        });
      }

      const ref = familyRef(event)
        .child("reservations/" + id);

      const result = await ref.transaction(existing =>
        existing
          ? undefined
          : {
              name,
              child: gift.child,
              gift: gift.name
            }
      );

      if (!result.committed) {
        return response(409, {
          error: "Someone has already reserved this gift. Please refresh the page."
        });
      }

      return response(200, {
        ok: true
      });
    }

    if (!isAdmin(event)) {
      return response(401, {
        error: "Please unlock Website Control again."
      });
    }

    if (body.action === "save") {
      if (
        !Array.isArray(body.gifts) ||
        !body.reservations ||
        typeof body.reservations !== "object"
      ) {
        return response(400, {
          error: "Invalid gift list."
        });
      }

      if (body.gifts.length > 500) {
        return response(400, {
          error: "Too many gifts."
        });
      }

      const gifts = body.gifts.map(g => ({
        id: cleanText(g.id, 100),

        child: CHILDREN.includes(g.child)
          ? g.child
          : (CHILDREN[0] || ""),

        name: cleanText(g.name, 150),
        description: cleanText(g.description, 1000),
        price: cleanText(g.price, 50),
        emoji: cleanText(g.emoji, 20) || "🎁",

        image:
          typeof g.image === "string" &&
          g.image.length <= 600000 &&
          (
            /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(g.image) ||
            /^https?:\/\//i.test(g.image)
          )
            ? g.image
            : "",

        link: cleanText(g.link, 1000)
      })).filter(g => g.id && g.name);

      const reservations = {};

      for (const [id, r] of Object.entries(body.reservations)) {
        if (
          gifts.some(g => g.id === id) &&
          r &&
          typeof r === "object"
        ) {
          reservations[id] = {
            name: cleanText(r.name, 80),
            child: cleanText(r.child, 30),
            gift: cleanText(r.gift, 150)
          };
        }
      }

      await familyRef(event).set({
        gifts,
        reservations
      });

      return response(200, {
        ok: true
      });
    }

    return response(400, {
      error: "Unknown action."
    });

  } catch (err) {
    console.error(
      "family-data function error:",
      err && err.message
    );

    return response(500, {
      error: "The family gift list could not connect. Please check the Netlify variables and Firebase setup."
    });
  }
};

