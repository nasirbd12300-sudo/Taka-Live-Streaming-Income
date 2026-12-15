
const express = require("express");
const crypto = require("crypto");
const { AccessToken } = require("livekit-server-sdk");

const router = express.Router();

function checkLiveKitConfig(res) {
  if (
    !process.env.LIVEKIT_URL ||
    !process.env.LIVEKIT_API_KEY ||
    !process.env.LIVEKIT_API_SECRET
  ) {
    res.status(503).json({
      success: false,
      message: "Live streaming is not configured"
    });
    return false;
  }

  return true;
}

// Active live streams
router.get("/streams", async (req, res) => {
  try {
    const pool = req.app.locals.pool;

    const result = await pool.query(
      `SELECT l.id, l.title, l.created_at,
              u.member_id, u.display_name
       FROM live_sessions l
       JOIN users u ON u.id = l.host_user_id
       WHERE l.status = 'live'
       ORDER BY l.created_at DESC
       LIMIT 100`
    );

    res.json({
      success: true,
      streams: result.rows
    });
  } catch (error) {
    console.error("Live list error:", error.message);
    res.status(500).json({
      success: false,
      message: "লাইভ তালিকা পাওয়া যায়নি"
    });
  }
});

// Start live stream
router.post("/start", async (req, res) => {
  if (!checkLiveKitConfig(res)) return;

  const pool = req.app.locals.pool;
  const title =
    typeof req.body?.title === "string"
      ? req.body.title.trim()
      : "";

  if (!title || title.length > 100) {
    return res.status(400).json({
      success: false,
      message: "লাইভের শিরোনাম ১ থেকে ১০০ অক্ষরের মধ্যে দিন"
    });
  }

  const roomName = `tl-${crypto.randomUUID()}`;

  try {
    const result = await pool.query(
      `INSERT INTO live_sessions
       (host_user_id, title, room_name)
       VALUES ($1, $2, $3)
       RETURNING id, title, room_name`,
      [req.user.id, title, roomName]
    );

    const live = result.rows[0];

    const token = new AccessToken(
      process.env.LIVEKIT_API_KEY,
      process.env.LIVEKIT_API_SECRET,
      {
        identity: req.user.id,
        ttl: 3600
      }
    );

    token.addGrant({
      roomJoin: true,
      room: roomName,
      canPublish: true,
      canSubscribe: true
    });

    res.status(201).json({
      success: true,
      live,
      token: await token.toJwt(),
      serverUrl: process.env.LIVEKIT_URL
    });
  } catch (error) {
    console.error("Start live error:", error.message);

    if (error.code === "23505") {
      return res.status(409).json({
        success: false,
        message: "আপনার একটি লাইভ ইতিমধ্যে চালু আছে"
      });
    }

    res.status(500).json({
      success: false,
      message: "লাইভ শুরু করা যায়নি"
    });
  }
});

// Join a live stream as viewer
router.post("/:id/join", async (req, res) => {
  if (!checkLiveKitConfig(res)) return;

  const pool = req.app.locals.pool;

  try {
    const result = await pool.query(
      `SELECT id, room_name
       FROM live_sessions
       WHERE id = $1 AND status = 'live'`,
      [req.params.id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        success: false,
        message: "লাইভটি আর চালু নেই"
      });
    }

    const live = result.rows[0];

    const token = new AccessToken(
      process.env.LIVEKIT_API_KEY,
      process.env.LIVEKIT_API_SECRET,
      {
        identity: req.user.id,
        ttl: 3600
      }
    );

    token.addGrant({
      roomJoin: true,
      room: live.room_name,
      canPublish: false,
      canPublishData: false,
      canSubscribe: true
    });

    res.json({
      success: true,
      token: await token.toJwt(),
      serverUrl: process.env.LIVEKIT_URL
    });
  } catch (error) {
    console.error("Join live error:", error.message);
    res.status(500).json({
      success: false,
      message: "লাইভে যোগ দেওয়া যায়নি"
    });
  }
});

// End own live stream
router.post("/:id/end", async (req, res) => {
  const pool = req.app.locals.pool;

  try {
    const result = await pool.query(
      `UPDATE live_sessions
       SET status = 'ended', ended_at = NOW()
       WHERE id = $1
         AND host_user_id = $2
         AND status = 'live'
       RETURNING id`,
      [req.params.id, req.user.id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        success: false,
        message: "লাইভ পাওয়া যায়নি অথবা এটি আপনার নয়"
      });
    }

    res.json({
      success: true,
      message: "লাইভ বন্ধ হয়েছে"
    });
  } catch (error) {
    console.error("End live error:", error.message);
    res.status(500).json({
      success: false,
      message: "লাইভ বন্ধ করা যায়নি"
    });
  }
});

module.exports = router;
