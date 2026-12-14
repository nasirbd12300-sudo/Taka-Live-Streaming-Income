const express = require("express");
const crypto = require("crypto");
const { promisify } = require("util");

const router = express.Router();
const scrypt = promisify(crypto.scrypt);

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = await scrypt(password, salt, 64);
  return `${salt.toString("hex")}:${hash.toString("hex")}`;
}

function generateReferralCode() {
  return crypto.randomBytes(6).toString("hex").toUpperCase();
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

  const { phone, display_name, password, referral_code } = req.body;

  if (!phone || !display_name || !password) {
    return res.status(400).json({
      success: false,
      message: "নাম, মোবাইল নম্বর ও পাসওয়ার্ড দিতে হবে"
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

  if (!cleanName) {
    return res.status(400).json({
      success: false,
      message: "আপনার নাম লিখুন"
    });
  }

  try {
    const passwordHash = await hashPassword(password);
    const referral = generateReferralCode();

    // Member ID ডেটাবেজ নিজে তৈরি করবে
    const result = await pool.query(
      `INSERT INTO users
       (phone, display_name, password_hash, referral_code, referred_by)
       VALUES (
         $1, $2, $3, $4,
         (SELECT id FROM users WHERE referral_code = $5)
       )
       RETURNING
         id,
         member_id,
         phone,
         display_name,
         referral_code,
         account_status`,
      [
        cleanPhone,
        cleanName,
        passwordHash,
        referral,
        referral_code || null
      ]
    );

    const user = result.rows[0];

    res.status(201).json({
      success: true,
      message: "অ্যাকাউন্ট তৈরি হয়েছে। অ্যাডমিন অনুমোদনের অপেক্ষায় আছে।",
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
    if (error.code === "23505") {
      return res.status(409).json({
        success: false,
        message: "এই মোবাইল নম্বর দিয়ে আগে অ্যাকাউন্ট তৈরি হয়েছে"
      });
    }

    console.error("Registration error:", error.message);

    res.status(500).json({
      success: false,
      message: "অ্যাকাউন্ট তৈরি করা যায়নি"
    });
  }
});

// লগইন: SMS যাচাই নয়, শুধু অ্যাডমিন অনুমোদন লাগবে
router.post("/login", async (req, res) => {
  const pool = req.app.locals.pool;

  if (!pool) {
    return res.status(500).json({
      success: false,
      message: "Database connection unavailable"
    });
  }

  const { phone, password } = req.body;

  if (!phone || !password) {
    return res.status(400).json({
      success: false,
      message: "মোবাইল নম্বর ও পাসওয়ার্ড দিন"
    });
  }

  const cleanPhone = phone.replace(/[\s-]/g, "");

  try {
    const result = await pool.query(
      `SELECT
         id,
         member_id,
         phone,
         display_name,
         password_hash,
         account_status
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

    res.json({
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

    res.status(500).json({
      success: false,
      message: "লগইন করা যায়নি"
    });
  }
});

module.exports = router;
