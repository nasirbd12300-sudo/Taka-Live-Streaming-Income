
const express = require("express");
const crypto = require("crypto");
const { promisify } = require("util");

const router = express.Router();
const scrypt = promisify(crypto.scrypt);

const SESSION_DURATION = 7 * 24 * 60 * 60 * 1000;
const COOKIE_NAME = "taka_live_session";

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = await scrypt(password, salt, 64);

  return `${salt.toString("hex")}:${hash.toString("hex")}`;
}

function generateReferralCode() {
  return crypto.randomBytes(6).toString("hex").toUpperCase();
}

function getSessionSecret() {
  const secret = process.env.SESSION_SECRET;

  if (!secret || secret.length < 32) {
    throw new Error("SESSION_SECRET is missing or too short");
  }

  return secret;
}

function createSession(user) {
  const payload = Buffer.from(
    JSON.stringify({
      id: user.id,
      exp: Date.now() + SESSION_DURATION
    })
  ).toString("base64url");

  const signature = crypto
    .createHmac("sha256", getSessionSecret())
    .update(payload)
    .digest("base64url");

  return `${payload}.${signature}`;
}

function verifySession(token) {
  try {
    if (typeof token !== "string") return null;

    const parts = token.split(".");
    if (parts.length !== 2) return null;

    const [payload, signature] = parts;

    const expected = crypto
      .createHmac("sha256", getSessionSecret())
      .update(payload)
      .digest();

    const received = Buffer.from(signature, "base64url");

    if (
      received.length !== expected.length ||
      !crypto.timingSafeEqual(received, expected)
    ) {
      return null;
    }

    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );

    if (
      !data.id ||
      !Number.isFinite(data.exp) ||
      data.exp < Date.now()
    ) {
      return null;
    }

    return data;
  } catch (error) {
    return null;
  }
}

function getCookie(req, name) {
  const cookies = req.headers.cookie || "";

  for (const item of cookies.split(";")) {
    const index = item.indexOf("=");

    if (index < 0) continue;

    const key = item.slice(0, index).trim();
    const value = item.slice(index + 1).trim();

    if (key === name) return value;
  }

  return null;
}

function setSessionCookie(res, token) {
  let cookie =
    `${COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800`;

  if (process.env.NODE_ENV === "production") {
    cookie += "; Secure";
  }

  res.setHeader("Set-Cookie", cookie);
}

function clearSessionCookie(res) {
  let cookie =
    `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;

  if (process.env.NODE_ENV === "production") {
    cookie += "; Secure";
  }

  res.setHeader("Set-Cookie", cookie);
}

// লগইন করা সদস্য যাচাই
async function requireAuth(req, res, next) {
  try {
    const pool = req.app.locals.pool;

    if (!pool) {
      return res.status(500).json({
        success: false,
        message: "Database connection unavailable"
      });
    }

    const token = getCookie(req, COOKIE_NAME);
    const session = verifySession(token);

    if (!session) {
      return res.status(401).json({
        success: false,
        message: "লগইন করুন"
      });
    }

    // phone যুক্ত করা হয়েছে
    const result = await pool.query(
      `SELECT id, member_id, display_name, phone, account_status
       FROM users
       WHERE id = $1`,
      [session.id]
    );

    if (
      result.rows.length === 0 ||
      result.rows[0].account_status !== "active"
    ) {
      clearSessionCookie(res);

      return res.status(401).json({
        success: false,
        message: "আপনার অ্যাকাউন্ট চালু নেই। আবার লগইন করুন।"
      });
    }

    req.user = result.rows[0];

    return next();

  } catch (error) {
    console.error("Session verification error:", error.message);

    return res.status(500).json({
      success: false,
      message: "সেশন যাচাই করা যায়নি"
    });
  }
}

// নতুন অ্যাকাউন্ট তৈরি
router.post("/register", async (req, res) => {
  const pool = req.app.locals.pool;

  if (!pool) {
    return res.status(500).json({
      success: false,
      message: "Database connection unavailable"
    });
  }

  const { phone, display_name, password } = req.body || {};

  const referralCode =
    typeof req.body?.referral_code === "string"
      ? req.body.referral_code.trim().toUpperCase()
      : "";

  if (!phone || !display_name || !password) {
    return res.status(400).json({
      success: false,
      message: "নাম, মোবাইল নম্বর ও পাসওয়ার্ড দিতে হবে"
    });
  }

  if (
    typeof phone !== "string" ||
    typeof display_name !== "string" ||
    typeof password !== "string"
  ) {
    return res.status(400).json({
      success: false,
      message: "সঠিক তথ্য দিন"
    });
  }

  const cleanPhone = phone.replace(/[\s-]/g, "");
  const cleanName = display_name.trim();

  if (!/^\+?[0-9]{10,15}$/.test(cleanPhone)) {
    return res.status(400).json({
      success: false,
      message: "সঠিক মোবাইল নম্বর দিন"
    });
  }

  if (password.length < 10) {
    return res.status(400).json({
      success: false,
      message: "পাসওয়ার্ড কমপক্ষে ১০ অক্ষরের হতে হবে"
    });
  }

  if (!cleanName || cleanName.length > 80) {
    return res.status(400).json({
      success: false,
      message: "সঠিক নাম লিখুন"
    });
  }

  let client;

  try {
    client = await pool.connect();

    await client.query("BEGIN");

    let referredBy = null;

    if (referralCode) {
      const parent = await client.query(
        `SELECT id
         FROM users
         WHERE UPPER(referral_code) = $1
         LIMIT 1`,
        [referralCode]
      );

      if (parent.rows.length === 0) {
        await client.query("ROLLBACK");

        return res.status(400).json({
          success: false,
          message: "রেফারেল কোড সঠিক নয়। আবার পরীক্ষা করুন।"
        });
      }

      referredBy = parent.rows[0].id;
    }

    const passwordHash = await hashPassword(password);
    const referral = generateReferralCode();

    const result = await client.query(
      `INSERT INTO users
       (phone, display_name, password_hash, referral_code, referred_by)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, member_id, phone, display_name,
                 referral_code, account_status`,
      [cleanPhone, cleanName, passwordHash, referral, referredBy]
    );

    await client.query("COMMIT");

    const user = result.rows[0];

    return res.status(201).json({
      success: true,
      message: "অ্যাকাউন্ট তৈরি হয়েছে। অ্যাডমিন অনুমোদনের অপেক্ষায় আছে।",
      referral_applied: Boolean(referredBy),
      user: {
        id: user.id,
        member_id: user.member_id,
        phone: user.phone,
        display_name: user.display_name,
        referral_code: user.referral_code,
        account_status: user.account_status
      }
    });

  } catch (error) {
    if (client) {
      await client.query("ROLLBACK").catch(() => {});
    }

    if (error.code === "23505") {
      return res.status(409).json({
        success: false,
        message: "এই মোবাইল নম্বর দিয়ে আগে অ্যাকাউন্ট তৈরি হয়েছে"
      });
    }

    console.error("Registration error:", error.message);

    return res.status(500).json({
      success: false,
      message: "অ্যাকাউন্ট তৈরি করা যায়নি"
    });

  } finally {
    if (client) client.release();
  }
});

// লগইন
router.post("/login", async (req, res) => {
  const pool = req.app.locals.pool;

  if (!pool) {
    return res.status(500).json({
      success: false,
      message: "Database connection unavailable"
    });
  }

  const { phone, password } = req.body || {};

  if (
    typeof phone !== "string" ||
    typeof password !== "string" ||
    !phone.trim() ||
    !password
  ) {
    return res.status(400).json({
      success: false,
      message: "মোবাইল নম্বর ও পাসওয়ার্ড দিন"
    });
  }

  const cleanPhone = phone.replace(/[\s-]/g, "");

  try {
    const result = await pool.query(
      `SELECT id, member_id, phone, display_name,
              password_hash, account_status
       FROM users
       WHERE phone = $1`,
      [cleanPhone]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({
        success: false,
        message: "মোবাইল নম্বর অথবা পাসওয়ার্ড ভুল"
      });
    }

    const user = result.rows[0];

    if (!user.password_hash) {
      return res.status(401).json({
        success: false,
        message: "অ্যাকাউন্টের পাসওয়ার্ড পাওয়া যায়নি"
      });
    }

    const [saltHex, hashHex] = user.password_hash.split(":");

    if (
      !saltHex ||
      !hashHex ||
      !/^[0-9a-f]+$/i.test(saltHex) ||
      !/^[0-9a-f]+$/i.test(hashHex)
    ) {
      return res.status(401).json({
        success: false,
        message: "মোবাইল নম্বর অথবা পাসওয়ার্ড ভুল"
      });
    }

    const actualHash = await scrypt(
      password,
      Buffer.from(saltHex, "hex"),
      64
    );

    const savedHash = Buffer.from(hashHex, "hex");

    if (
      savedHash.length !== actualHash.length ||
      !crypto.timingSafeEqual(actualHash, savedHash)
    ) {
      return res.status(401).json({
        success: false,
        message: "মোবাইল নম্বর অথবা পাসওয়ার্ড ভুল"
      });
    }

    if (user.account_status === "pending") {
      return res.status(403).json({
        success: false,
        message: "আপনার অ্যাকাউন্ট অ্যাডমিন অনুমোদনের অপেক্ষায় আছে",
        member_id: user.member_id
      });
    }

    if (user.account_status !== "active") {
      return res.status(403).json({
        success: false,
        message: "আপনার অ্যাকাউন্ট বর্তমানে চালু নেই"
      });
    }

    const token = createSession(user);

    setSessionCookie(res, token);

    return res.json({
      success: true,
      message: "লগইন সফল হয়েছে",
      user: {
        id: user.id,
        member_id: user.member_id,
        phone: user.phone,
        display_name: user.display_name
      }
    });

  } catch (error) {
    console.error("Login error:", error.message);

    return res.status(500).json({
      success: false,
      message: "লগইন করা যায়নি"
    });
  }
});

// লগইন করা সদস্যের তথ্য
router.get("/me", requireAuth, (req, res) => {
  res.setHeader("Cache-Control", "no-store");

  return res.json({
    success: true,
    user: {
      id: req.user.id,
      member_id: req.user.member_id,
      display_name: req.user.display_name,
      phone: req.user.phone,
      account_status: req.user.account_status
    }
  });
});

// লগআউট
router.post("/logout", (req, res) => {
  clearSessionCookie(res);

  return res.json({
    success: true,
    message: "লগআউট সফল হয়েছে"
  });
});

router.requireAuth = requireAuth;

module.exports = router;
      
