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
  return crypto.createHmac("sha256", SESSION_SECRET)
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

  try {
    if (!safeEqual(sign(parts[0]), parts[1])) return false;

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
      message: "আবার অ্যাডমিন লগইন করুন।"
    });
  }

  next();
}

// LOGIN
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

// LOGOUT
router.post("/logout", (req, res) => {
  res.clearCookie("tl_admin", {
    httpOnly: true,
    secure: true,
    sameSite: "strict",
    path: "/"
  });

  res.json({ success: true });
});

// DASHBOARD STATS
router.get("/stats", requireAdmin, async (req, res) => {
  try {
    const pool = req.app.locals.pool;

    const [users, sales] = await Promise.all([
      pool.query(`
        SELECT
          COUNT(*)::int AS total_members,
          COUNT(*) FILTER (WHERE account_status='active')::int AS active_members,
          COUNT(*) FILTER (WHERE account_status='pending')::int AS pending_members,
          COUNT(*) FILTER (WHERE account_status='suspended')::int AS suspended_members
        FROM users
      `),

      pool.query(`
        SELECT currency,
          COALESCE(SUM(gross_amount),0)::numeric(18,2) AS paid_sales
        FROM sales
        WHERE status='paid'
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
    console.error(error.message);
    res.status(500).json({
      success: false,
      message: "হিসাব লোড করা যায়নি।"
    });
  }
});

// TEAM REPORT
router.get("/team/:memberId", requireAdmin, async (req, res) => {
  try {
    const pool = req.app.locals.pool;

    const memberResult = await pool.query(
      `SELECT id, member_id, display_name, referral_code
       FROM users WHERE member_id=$1 LIMIT 1`,
      [req.params.memberId]
    );

    if (!memberResult.rows.length) {
      return res.status(404).json({
        success: false,
        message: "সদস্য পাওয়া যায়নি।"
      });
    }

    const member = memberResult.rows[0];

    const result = await pool.query(`
      WITH RECURSIVE team AS (
        SELECT u.id,u.member_id,u.display_name,u.account_status,
          u.created_at,1 AS generation,ARRAY[$1::uuid,u.id] AS path
        FROM users u
        WHERE u.referred_by=$1

        UNION ALL

        SELECT c.id,c.member_id,c.display_name,c.account_status,
          c.created_at,p.generation+1,p.path||c.id
        FROM users c
        JOIN team p ON c.referred_by=p.id
        WHERE p.generation<10
          AND NOT c.id=ANY(p.path)
      )
      SELECT levels.generation,
        COUNT(team.id)::int AS member_count,
        COALESCE(
          json_agg(json_build_object(
            'memberId',team.member_id,
            'name',team.display_name,
            'status',team.account_status
          ) ORDER BY team.created_at)
          FILTER(WHERE team.id IS NOT NULL),
          '[]'::json
        ) AS members
      FROM generate_series(1,10) AS levels(generation)
      LEFT JOIN team ON team.generation=levels.generation
      GROUP BY levels.generation
      ORDER BY levels.generation
    `, [member.id]);

    const generations = result.rows.map(row => ({
      generation: row.generation,
      memberCount: row.member_count,
      members: row.members
    }));

    const totalMembers = generations.reduce(
      (sum, item) => sum + item.memberCount, 0
    );

    res.json({
      success: true,
      member,
      generations,
      totalMembers
    });

  } catch (error) {
    console.error(error.message);
    res.status(500).json({
      success: false,
      message: "টিম রিপোর্ট লোড করা যায়নি।"
    });
  }
});

// ASSIGN EXISTING MEMBER TO TEAM
router.post("/team/assign", requireAdmin, async (req, res) => {
  const { memberId, parentMemberId } = req.body || {};

  if (!memberId || !parentMemberId || memberId === parentMemberId) {
    return res.status(400).json({
      success: false,
      message: "দুটি আলাদা Member ID দিন।"
    });
  }

  const pool = req.app.locals.pool;
  if (!pool) {
    return res.status(500).json({
      success: false,
      message: "Database সংযুক্ত নেই।"
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const targetResult = await client.query(
      `SELECT id,member_id,referred_by
       FROM users WHERE member_id=$1 FOR UPDATE`,
      [memberId]
    );

    const parentResult = await client.query(
      `SELECT id,member_id
       FROM users WHERE member_id=$1 FOR UPDATE`,
      [parentMemberId]
    );

    if (!targetResult.rows.length || !parentResult.rows.length) {
      await client.query("ROLLBACK");
      return res.status(404).json({
        success: false,
        message: "সদস্য পাওয়া যায়নি।"
      });
    }

    const target = targetResult.rows[0];
    const parent = parentResult.rows[0];

    if (target.referred_by) {
      await client.query("ROLLBACK");
      return res.status(409).json({
        success: false,
        message: "সদস্য আগে থেকেই অন্য টিমে যুক্ত।"
      });
    }

    const cycle = await client.query(`
      WITH RECURSIVE descendants AS (
        SELECT id FROM users WHERE id=$1
        UNION
        SELECT u.id FROM users u
        JOIN descendants d ON u.referred_by=d.id
      )
      SELECT EXISTS(
        SELECT 1 FROM descendants WHERE id=$2
      ) AS creates_cycle
    `, [target.id, parent.id]);

    if (cycle.rows[0].creates_cycle) {
      await client.query("ROLLBACK");
      return res.status(400).json({
        success: false,
        message: "এই সম্পর্ক তৈরি করা যাবে না।"
      });
    }

    await client.query(
      `UPDATE users SET referred_by=$1 WHERE id=$2`,
      [parent.id, target.id]
    );

    await client.query("COMMIT");

    res.json({
      success: true,
      message: "সদস্য টিমে যুক্ত হয়েছে।",
      member: target.member_id,
      teamLeader: parent.member_id
    });

  } catch (error) {
    await client.query("ROLLBACK");
    console.error(error.message);

    res.status(500).json({
      success: false,
      message: "টিমে যুক্ত করা যায়নি।"
    });
  } finally {
    client.release();
  }
});

// PENDING MEMBERS
router.get("/pending-users", requireAdmin, async (req, res) => {
  try {
    const result = await req.app.locals.pool.query(`
      SELECT id,member_id,display_name,phone,referral_code,created_at
      FROM users
      WHERE account_status='pending'
      ORDER BY created_at ASC
      LIMIT 200
    `);

    res.json({ success: true, users: result.rows });

  } catch (error) {
    console.error(error.message);
    res.status(500).json({
      success: false,
      message: "সদস্যদের তথ্য লোড হয়নি।"
    });
  }
});

// APPROVE OR SUSPEND
router.patch("/users/:id/status", requireAdmin, async (req, res) => {
  const status = req.body?.status;

  if (!["active", "suspended"].includes(status)) {
    return res.status(400).json({
      success: false,
      message: "ভুল status।"
    });
  }

  try {
    const result = await req.app.locals.pool.query(
      `UPDATE users SET account_status=$1
       WHERE id=$2 AND account_status='pending'
       RETURNING id,member_id,account_status`,
      [status, req.params.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        success: false,
        message: "সদস্য পাওয়া যায়নি অথবা আগে থেকেই অনুমোদিত।"
      });
    }

    res.json({ success: true, user: result.rows[0] });

  } catch (error) {
    console.error(error.message);
    res.status(500).json({
      success: false,
      message: "পরিবর্তন করা যায়নি।"
    });
  }
});

module.exports = router;
