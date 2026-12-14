
const express = require("express");
const crypto = require("crypto");

const router = express.Router();

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.ADMIN_SESSION_SECRET;

const attempts = new Map();

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));

  return x.length === y.length &&
    crypto.timingSafeEqual(x, y);
}

function sign(value) {
  return crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(value)
    .digest("hex");
}

function createToken() {
  const payload = JSON.stringify({
    expires: Date.now() + 8 * 60 * 60 * 1000
  });

  const data = Buffer.from(payload).toString("base64url");
  return data + "." + sign(data);
}

function verifyToken(token) {
  if (!token || !SESSION_SECRET) return false;

  const parts = token.split(".");
  if (parts.length !== 2) return false;

  if (!safeEqual(sign(parts[0]), parts[1])) return false;

  try {
    const payload = JSON.parse(
      Buffer.from(parts[0], "base64url").toString()
    );

    return payload.expires > Date.now();
  } catch {
    return false;
  }
}

function requireAdmin(req, res, next) {
  if (!verifyToken(req.cookies?.tl_admin)) {
    return res.status(401).json({
      success: false,
      message: "অনুমতি নেই। আবার লগইন করুন।"
    });
  }

  next();
}

// Admin Login
router.post("/login", (req, res) => {
  if (!ADMIN_PASSWORD || !SESSION_SECRET) {
    return res.status(500).json({
      success: false,
      message: "Admin environment variables সেট করা নেই।"
    });
  }

  const ip = req.ip || "unknown";
  const now = Date.now();

  const record = attempts.get(ip) || {
    count: 0,
    start: now
  };

  if (now - record.start > 15 * 60 * 1000) {
    record.count = 0;
    record.start = now;
  }

  if (record.count >= 10) {
    return res.status(429).json({
      success: false,
      message: "অনেকবার চেষ্টা হয়েছে। পরে চেষ্টা করুন।"
    });
  }

  record.count++;
  attempts.set(ip, record);

  if (!safeEqual(req.body?.password || "", ADMIN_PASSWORD)) {
    return res.status(401).json({
      success: false,
      message: "পাসওয়ার্ড ভুল।"
    });
  }

  attempts.delete(ip);

  res.cookie("tl_admin", createToken(), {
    httpOnly: true,
    secure: true,
    sameSite: "strict",
    maxAge: 8 * 60 * 60 * 1000,
    path: "/"
  });

  res.json({ success: true });
});

// Admin Logout
router.post("/logout", (req, res) => {
  res.clearCookie("tl_admin", {
    httpOnly: true,
    secure: true,
    sameSite: "strict",
    path: "/"
  });

  res.json({ success: true });
});

// Dashboard Statistics
router.get("/stats", requireAdmin, async (req, res) => {
  try {
    const pool = req.app.locals.pool;

    if (!pool) {
      return res.status(500).json({
        success: false,
        message: "Database সংযুক্ত নেই।"
      });
    }

    const [users, sales] = await Promise.all([
      pool.query(`
        SELECT
          COUNT(*)::int AS total_members,
          COUNT(*) FILTER (
            WHERE account_status = 'active'
          )::int AS active_members,
          COUNT(*) FILTER (
            WHERE account_status = 'pending'
          )::int AS pending_members,
          COUNT(*) FILTER (
            WHERE account_status = 'suspended'
          )::int AS suspended_members
        FROM users
      `),

      pool.query(`
        SELECT
          currency,
          COALESCE(
            SUM(gross_amount), 0
          )::numeric(18,2) AS paid_sales
        FROM sales
        WHERE status = 'paid'
        GROUP BY currency
        ORDER BY currency
      `)
    ]);

    res.json({
      success: true,
      members: users.rows[0],
      paidSales: sales.rows
    });

  } catch (error) {
    console.error("Admin stats error:", error.message);

    res.status(500).json({
      success: false,
      message: "হিসাব লোড করা যায়নি।"
    });
  }
});

// Pending Members
router.get("/pending-users", requireAdmin, async (req, res) => {
  try {
    const pool = req.app.locals.pool;

    const result = await pool.query(`
      SELECT
        id,
        member_id,
        display_name,
        phone,
        referral_code,
        created_at
      FROM users
      WHERE account_status = 'pending'
      ORDER BY created_at ASC
      LIMIT 200
    `);

    res.json({
      success: true,
      users: result.rows
    });

  } catch (error) {
    console.error("Admin users error:", error.message);

    res.status(500).json({
      success: false,
      message: "সদস্যদের তথ্য লোড হয়নি।"
    });
  }
});

// Approve or Suspend Member
router.patch("/users/:id/status", requireAdmin, async (req, res) => {
  const status = req.body?.status;

  if (!["active", "suspended"].includes(status)) {
    return res.status(400).json({
      success: false,
      message: "ভুল status।"
    });
  }

  try {
    const pool = req.app.locals.pool;

    const result = await pool.query(
      `UPDATE users
       SET account_status = $1
       WHERE id = $2
       AND account_status = 'pending'
       RETURNING id, member_id, account_status`,
      [status, req.params.id]
    );

    if (result.rowCount === 0) {
      return res.status(404).json({
        success: false,
        message: "সদস্য পাওয়া যায়নি।"
      });
    }

    res.json({
      success: true,
      user: result.rows[0]
    });

  } catch (error) {
    console.error("Admin status error:", error.message);

    res.status(500).json({
      success: false,
      message: "পরিবর্তন করা যায়নি।"
    });
  }
});

module.exports = router;
