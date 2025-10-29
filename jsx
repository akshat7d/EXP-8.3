// ================================================
// Role-Based Access Control (RBAC) with JWT
// ================================================

const express = require("express");
const jwt = require("jsonwebtoken");
const bodyParser = require("body-parser");

const app = express();
app.use(bodyParser.json());

// Secret key for signing JWTs (keep in .env in real apps)
const JWT_SECRET = "mysecretkey123";

// ------------------------------------
// Hardcoded users (username + password + role)
// ------------------------------------
const users = [
  { username: "admin", password: "admin123", role: "Admin" },
  { username: "mod", password: "mod123", role: "Moderator" },
  { username: "user", password: "user123", role: "User" },
];

// ------------------------------------
// LOGIN — generates JWT with role info
// ------------------------------------
app.post("/login", (req, res) => {
  const { username, password } = req.body;

  // Find user in hardcoded list
  const user = users.find(
    (u) => u.username === username && u.password === password
  );

  if (!user) {
    return res.status(401).json({ message: "Invalid username or password" });
  }

  // Create JWT payload with role
  const token = jwt.sign(
    { username: user.username, role: user.role },
    JWT_SECRET,
    { expiresIn: "1h" }
  );

  res.json({
    message: `Login successful as ${user.role}`,
    token,
  });
});

// ------------------------------------
// JWT Verification Middleware
// ------------------------------------
function verifyToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ message: "Token missing or malformed" });
  }

  const token = authHeader.split(" ")[1];

  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) {
      return res.status(403).json({ message: "Invalid or expired token" });
    }

    req.user = decoded; // attach username & role to request
    next();
  });
}

// ------------------------------------
// Role Authorization Middleware
// ------------------------------------
function authorizeRoles(...allowedRoles) {
  return (req, res, next) => {
    if (!allowedRoles.includes(req.user.role)) {
      return res
        .status(403)
        .json({ message: `Access denied: ${req.user.role} not authorized` });
    }
    next();
  };
}

// ------------------------------------
// PROTECTED ROUTES BASED ON ROLES
// ------------------------------------

// Admin-only route
app.get("/admin", verifyToken, authorizeRoles("Admin"), (req, res) => {
  res.json({
    message: "Welcome to the Admin Dashboard!",
    user: req.user,
  });
});

// Moderator-only route
app.get("/moderator", verifyToken, authorizeRoles("Moderator", "Admin"), (req, res) => {
  res.json({
    message: "Welcome to the Moderator Management Page!",
    user: req.user,
  });
});

// User (any logged-in user)
app.get("/profile", verifyToken, authorizeRoles("User", "Moderator", "Admin"), (req, res) => {
  res.json({
    message: `Hello ${req.user.username}, this is your profile.`,
    user: req.user,
  });
});

// Public route
app.get("/", (req, res) => {
  res.send("Public route — use /login to get a JWT token.");
});

// ------------------------------------
// START SERVER
// ------------------------------------
const PORT = 3000;
app.listen(PORT, () => {
  console.log(`✅ RBAC Server running at http://localhost:${PORT}`);
});
