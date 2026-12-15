
const express = require("express");
const { Pool } = require("pg");
const path = require("path");

const app = express();

app.use(express.json({ limit: "20kb" }));

// Cookie Parser
app.use((req, res, next) => {
  req.cookies = {};

  const cookieHeader = req.headers.cookie || "";

  cookieHeader.split(";").forEach(cookie => {
    const parts = cookie.trim().split("=");

    if (parts.length >= 2) {
      const key = parts.shift();
      const value = parts.join("=");

      try {
        req.cookies[key] = decodeURIComponent(value);
      } catch {
        req.cookies[key] = value;
      }
    }
  });

  next();
});

// Database Connection
const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: { rejectUnauthorized: false }
    })
  : null;

app.locals.pool = pool;

// Authentication API
app.use("/api/auth", require("./auth"));

// Admin API
app.use("/api/admin", require("./admin"));

// Registration Page
app.get("/register", (req, res) => {
  res.sendFile(path.join(__dirname, "../register.html"));
});

// Login Page
app.get("/login", (req, res) => {
  res.sendFile(path.join(__dirname, "../login.html"));
});

// Admin Panel Page
app.get("/admin", (req, res) => {
  res.sendFile(path.join(__dirname, "../admin.html"));
});

// Home
app.get("/", (req, res) => {
  res.json({
    app: "Taka Live Streaming Income",
    status: "Server is running"
  });
});

// Server Health
app.get("/api/health", (req, res) => {
  res.json({ success: true });
});

// Database Health
app.get("/api/db-health", async (req, res) => {
  if (!pool) {
    return res.status(500).json({
      success: false,
      message: "Database URL is missing"
    });
  }

  try {
    await pool.query("SELECT 1");

    res.json({
      success: true,
      database: "connected"
    });
  } catch (error) {
    console.error("Database connection failed:", error.message);

    res.status(500).json({
      success: false,
      database: "disconnected"
    });
  }
});

// Start Server
const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
