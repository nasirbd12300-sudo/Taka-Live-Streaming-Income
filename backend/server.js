
const express = require("express");
const { Pool } = require("pg");
const path = require("path");

const app = express();
app.use(express.json({ limit: "20kb" }));

const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: { rejectUnauthorized: false }
    })
  : null;

app.locals.pool = pool;

// Registration ও Login API
app.use("/api/auth", require("./auth"));

// Registration Form
app.get("/register", (req, res) => {
  res.sendFile(path.join(__dirname, "../register.html"));
});

app.get("/", (req, res) => {
  res.json({
    app: "Taka Live Streaming Income",
    status: "Server is running"
  });
});

app.get("/api/health", (req, res) => {
  res.json({ success: true });
});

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

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
