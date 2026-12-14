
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
  const { phone, display_name, password, referral_code } = req.body;

  if (!phone || !display_name || !password) {
    return res.status(400).json({
      success: false,
      message: "Phone, name and password are required"
    });
  }

  if (!/^\+?[0-9]{10,15}$/.test(phone)) {
    return res.status(400).json({
      success: false,
      message: "Invalid phone number"
    });
  }

  if (password.length < 10) {
    return res.status(400).json({
      success: false,
      message: "Password must be at least 10 characters"
    });
  }

  try {
    const passwordHash = await hashPassword(password);
    const referral = generateReferralCode();

    const result = await pool.query(
      `INSERT INTO users
       (phone, display_name, password_hash, referral_code, referred_by)
       VALUES (
         $1, $2, $3, $4,
         (SELECT id FROM users WHERE referral_code = $5)
       )
       RETURNING id, phone, display_name, referral_code, account_status`,
      [
        phone,
        display_name.trim(),
        passwordHash,
        referral,
        referral_code || null
      ]
    );

    res.status(201).json({
      success: true,
      message: "Account created. Phone verification is still required.",
      user: result.rows[0]
    });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        success: false,
        message: "Phone number or referral code already exists"
      });
    }

    console.error("Registration error:", error.message);
    res.status(500).json({
      success: false,
      message: "Registration failed"
    });
  }
});

// লগইন
router.post("/login", async (req, res) => {
  const pool = req.app.locals.pool;
  const { phone, password } = req.body;

  if (!phone || !password) {
    return res.status(400).json({
      success: false,
      message: "Phone and password are required"
    });
  }

  try {
    const result = await pool.query(
      `SELECT id, phone, display_name, password_hash,
              account_status, phone_verified_at
       FROM users WHERE phone = $1`,
      [phone]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({
        success: false,
        message: "Invalid phone or password"
      });
    }

    const user = result.rows[0];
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
        message: "Invalid phone or password"
      });
    }

    if (!user.phone_verified_at || user.account_status !== "active") {
      return res.status(403).json({
        success: false,
        message: "Phone verification and account approval required"
      });
    }

    res.json({
      success: true,
      message: "Login successful",
      user: {
        id: user.id,
        phone: user.phone,
        display_name: user.display_name
      }
    });
  } catch (error) {
    console.error("Login error:", error.message);
    res.status(500).json({
      success: false,
      message: "Login failed"
    });
  }
});

module.exports = router;
        
