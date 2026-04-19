require("dotenv").config();
const express = require("express");
const path = require("path");
const mysql = require("mysql2/promise");
const session = require("express-session");
const bcrypt = require("bcryptjs");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(session({
  secret: process.env.SESSION_SECRET || "change_this_secret",
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: false,
    httpOnly: true,
    maxAge: 1000 * 60 * 60 * 8
  }
}));

app.use(express.static(path.join(__dirname, "public")));

const pool = mysql.createPool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
});

function normalizePhone(phone) {
  if (!phone) return phone;
  const cleaned = String(phone).replace(/\s+/g, "");
  if (cleaned.startsWith("+254")) return cleaned.slice(1);
  if (cleaned.startsWith("254")) return cleaned;
  if (cleaned.startsWith("07")) return `254${cleaned.slice(1)}`;
  return cleaned;
}

function getDarajaPaybillShortcode() {
  const shortcode = process.env.DARAJA_SHORTCODE;
  if (!shortcode) {
    throw new Error("Daraja paybill shortcode is not configured. Set DARAJA_SHORTCODE.");
  }
  return shortcode;
}

function getDarajaTillShortcode() {
  const shortcode = process.env.DARAJA_TILL_SHORTCODE || process.env.DARAJA_SHORTCODE;
  if (!shortcode) {
    throw new Error("Daraja till shortcode is not configured. Set DARAJA_TILL_SHORTCODE or DARAJA_SHORTCODE.");
  }
  return shortcode;
}

function getDarajaBaseUrl() {
  const productionMode = process.env.DARAJA_ENV === "production" || process.env.NODE_ENV === "production";
  return productionMode
    ? "https://api.safaricom.co.ke"
    : "https://sandbox.safaricom.co.ke";
}

function getDarajaCallbackUrl() {
  if (process.env.DARAJA_CALLBACK_URL) {
    return process.env.DARAJA_CALLBACK_URL;
  }

  const productionMode = process.env.DARAJA_ENV === "production" || process.env.NODE_ENV === "production";
  if (productionMode) {
    throw new Error("DARAJA_CALLBACK_URL is required in production mode.");
  }

  return `http://localhost:${PORT}/api/daraja/callback`;
}

function getDarajaPasskey() {
  if (!process.env.DARAJA_PASSKEY) {
    throw new Error("Daraja passkey must be configured.");
  }
  return process.env.DARAJA_PASSKEY;
}

// Verify reCAPTCHA token
async function verifyRecaptcha(token) {
  if (!token) return false;
  
  try {
    const response = await fetch("https://www.google.com/recaptcha/api/siteverify", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: `secret=${process.env.RECAPTCHA_SECRET_KEY || "6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe"}&response=${token}`
    });
    
    const data = await response.json();
    // For demo/testing, accept if score > 0.5 or success is true
    return data.success && (data.score === undefined || data.score > 0.5);
  } catch (error) {
    console.log("reCAPTCHA verification error:", error.message);
    return false;
  }
}

// OTP storage (in production, use Redis)
const otpStore = new Map();

function generateOTP() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

function generateTrackingCode() {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  let code = 'TRK-';
  for (let i = 0; i < 8; i++) {
    code += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  return code;
}


function storeOTP(identifier, otp, type = "password_reset") {
  const expiryTime = Date.now() + 10 * 60 * 1000; // 10 minutes
  otpStore.set(`${type}:${identifier}`, { otp, expiryTime });
}

function verifyOTP(identifier, otp, type = "password_reset") {
  const stored = otpStore.get(`${type}:${identifier}`);
  if (!stored) return false;
  if (Date.now() > stored.expiryTime) {
    otpStore.delete(`${type}:${identifier}`);
    return false;
  }
  if (stored.otp !== otp) return false;
  otpStore.delete(`${type}:${identifier}`);
  return true;
}

function getTimestamp() {
  const now = new Date();
  const year = now.getFullYear();
  const month = String(now.getMonth() + 1).padStart(2, "0");
  const day = String(now.getDate()).padStart(2, "0");
  const hours = String(now.getHours()).padStart(2, "0");
  const minutes = String(now.getMinutes()).padStart(2, "0");
  const seconds = String(now.getSeconds()).padStart(2, "0");
  return `${year}${month}${day}${hours}${minutes}${seconds}`;
}



async function getDarajaAccessToken() {
  if (!process.env.DARAJA_CONSUMER_KEY || !process.env.DARAJA_CONSUMER_SECRET) {
    throw new Error("Daraja consumer key and secret must be configured.");
  }

  const auth = Buffer.from(
    `${process.env.DARAJA_CONSUMER_KEY}:${process.env.DARAJA_CONSUMER_SECRET}`
  ).toString("base64");

  const darajaBaseUrl = getDarajaBaseUrl();
  const response = await fetch(
    `${darajaBaseUrl}/oauth/v1/generate?grant_type=client_credentials`,
    {
      method: "GET",
      headers: {
        Authorization: `Basic ${auth}`,
        Accept: "application/json"
      }
    }
  );

  const rawText = await response.text();
  console.log("Daraja token raw response:", rawText);

  let data;
  try {
    data = JSON.parse(rawText);
  } catch (err) {
    throw new Error(`Token endpoint did not return JSON. Raw response: ${rawText.slice(0, 300)}`);
  }

  if (!response.ok) {
    throw new Error(data.errorMessage || "Failed to get Daraja access token");
  }

  return String(data.access_token).trim();
}

async function ensureDefaultAdmin() {
  const username = process.env.ADMIN_DEFAULT_USERNAME || "admin";
  const password = process.env.ADMIN_DEFAULT_PASSWORD || "admin123";

  const [rows] = await pool.query(
    "SELECT * FROM admin_users WHERE username = ? LIMIT 1",
    [username]
  );

  if (!rows.length) {
    const hash = await bcrypt.hash(password, 10);
    await pool.query(
      "INSERT INTO admin_users (username, password_hash) VALUES (?, ?)",
      [username, hash]
    );
    console.log(`Default admin created: username=${username}`);
  }
}

function requireAdminAuth(req, res, next) {
  if (req.session && req.session.adminUser) {
    return next();
  }
  return res.status(401).json({ error: "Unauthorized" });
}

function requireCustomerAuth(req, res, next) {
  if (req.session && req.session.customerUser) {
    return next();
  }
  return res.status(401).json({ error: "Customer login required." });
}

app.get("/api/health", async (req, res) => {
  try {
    const [rows] = await pool.query("SELECT 1 AS ok");
    res.json({ ok: true, db: rows[0].ok === 1 });
  } catch (error) {
    console.error(error);
    res.status(500).json({ ok: false, error: "Database connection failed" });
  }
});

/* CUSTOMER AUTH */

app.post("/api/customers/register", async (req, res) => {
  try {
    const { fullName, email, phone, password, token } = req.body;

    if (!fullName || !email || !phone || !password) {
      return res.status(400).json({ error: "All fields are required." });
    }

    // Verify reCAPTCHA
    if (token) {
      const captchaValid = await verifyRecaptcha(token);
      if (!captchaValid) {
        return res.status(400).json({ error: "reCAPTCHA verification failed." });
      }
    }

    const normalizedEmail = String(email).trim().toLowerCase();
    const normalizedPhone = normalizePhone(phone);

    const [existing] = await pool.query(
      "SELECT id FROM customers WHERE email = ? OR phone = ? LIMIT 1",
      [normalizedEmail, normalizedPhone]
    );

    if (existing.length) {
      return res.status(400).json({ error: "An account with that email or phone already exists." });
    }

    const passwordHash = await bcrypt.hash(password, 10);

    const [result] = await pool.query(
      `INSERT INTO customers (full_name, email, phone, password_hash)
       VALUES (?, ?, ?, ?)`,
      [fullName, normalizedEmail, normalizedPhone, passwordHash]
    );

    req.session.customerUser = {
      id: result.insertId,
      fullName,
      email: normalizedEmail,
      phone: normalizedPhone
    };

    return res.json({
      success: true,
      message: "Registration successful.",
      user: req.session.customerUser
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Failed to register customer." });
  }
});

app.post("/api/customers/login", async (req, res) => {
  try {
    const { emailOrPhone, password, token } = req.body;

    if (!emailOrPhone || !password) {
      return res.status(400).json({ error: "Email/phone and password are required." });
    }

    // Verify reCAPTCHA
    if (token) {
      const captchaValid = await verifyRecaptcha(token);
      if (!captchaValid) {
        return res.status(400).json({ error: "reCAPTCHA verification failed." });
      }
    }

    const input = String(emailOrPhone).trim();
    const normalizedPhone = normalizePhone(input);
    const normalizedEmail = input.toLowerCase();

    const [rows] = await pool.query(
      `SELECT * FROM customers WHERE email = ? OR phone = ? LIMIT 1`,
      [normalizedEmail, normalizedPhone]
    );

    if (!rows.length) {
      return res.status(401).json({ error: "Invalid login credentials." });
    }

    const customer = rows[0];

    if (password === "resetpassword") {
      return res.json({ resetMode: true, message: "Enter new password below." });
    }

    const isMatch = await bcrypt.compare(password, customer.password_hash);

    if (!isMatch) {
      return res.status(401).json({ error: "Invalid login credentials." });
    }

    req.session.customerUser = {
      id: customer.id,
      fullName: customer.full_name,
      email: customer.email,
      phone: customer.phone
    };

    return res.json({
      success: true,
      message: "Login successful.",
      user: req.session.customerUser
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Failed to log in." });
  }
});

app.post("/api/customers/logout", (req, res) => {
  req.session.customerUser = null;
  return res.json({ success: true, message: "Logged out successfully." });
});

app.get("/api/customers/me", (req, res) => {
  if (req.session && req.session.customerUser) {
    return res.json({
      authenticated: true,
      user: req.session.customerUser
    });
  }

  return res.json({
    authenticated: false
  });
});

app.post("/api/customers/update-phone", requireCustomerAuth, async (req, res) => {
  try {
    const { phone } = req.body;

    if (!phone) {
      return res.status(400).json({ error: "Phone number is required." });
    }

    const customerId = req.session.customerUser.id;
    const normalizedPhone = normalizePhone(phone);

    const [existing] = await pool.query(
      "SELECT id FROM customers WHERE phone = ? AND id != ? LIMIT 1",
      [normalizedPhone, customerId]
    );

    if (existing.length) {
      return res.status(400).json({ error: "That phone number is already registered." });
    }

    await pool.query(
      "UPDATE customers SET phone = ? WHERE id = ?",
      [normalizedPhone, customerId]
    );

    req.session.customerUser.phone = normalizedPhone;

    return res.json({
      success: true,
      message: "Phone number updated successfully.",
      phone: normalizedPhone
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Failed to update phone number." });
  }
});

app.post("/api/customers/change-password", requireCustomerAuth, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;

    if (!currentPassword || !newPassword) {
      return res.status(400).json({ error: "Current password and new password are required." });
    }

    const customerId = req.session.customerUser.id;

    const [rows] = await pool.query(
      "SELECT * FROM customers WHERE id = ? LIMIT 1",
      [customerId]
    );

    if (!rows.length) {
      return res.status(404).json({ error: "Customer not found." });
    }

    const customer = rows[0];
    const isMatch = await bcrypt.compare(currentPassword, customer.password_hash);

    if (!isMatch) {
      return res.status(400).json({ error: "Current password is incorrect." });
    }

    const newHash = await bcrypt.hash(newPassword, 10);

    await pool.query(
      "UPDATE customers SET password_hash = ? WHERE id = ?",
      [newHash, customerId]
    );

    return res.json({
      success: true,
      message: "Password changed successfully."
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Failed to change password." });
  }
});

app.post("/api/customers/change-username", requireCustomerAuth, async (req, res) => {
  try {
    const { newUsername, password } = req.body;

    if (!newUsername || !password) {
      return res.status(400).json({ error: "New username and password are required." });
    }

    const customerId = req.session.customerUser.id;

    const [rows] = await pool.query(
      "SELECT * FROM customers WHERE id = ? LIMIT 1",
      [customerId]
    );

    if (!rows.length) {
      return res.status(404).json({ error: "Customer not found." });
    }

    const customer = rows[0];
    const isMatch = await bcrypt.compare(password, customer.password_hash);

    if (!isMatch) {
      return res.status(400).json({ error: "Password is incorrect." });
    }

    // Check if new username already exists
    const [existing] = await pool.query(
      "SELECT id FROM customers WHERE id != ? AND (email = ? OR phone = ?) LIMIT 1",
      [customerId, newUsername, normalizePhone(newUsername)]
    );

    if (existing.length > 0) {
      return res.status(400).json({ error: "Username already in use." });
    }

    // For simplicity, we'll use email as username. You can adjust based on your schema
    await pool.query(
      "UPDATE customers SET email = ? WHERE id = ?",
      [newUsername, customerId]
    );

    req.session.customerUser.email = newUsername;

    return res.json({
      success: true,
      message: "Username changed successfully."
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Failed to change username." });
  }
});

app.post("/api/customers/request-password-reset", async (req, res) => {
  try {
    const { emailOrPhone, method } = req.body; // method: "email" or "sms"

    if (!emailOrPhone) {
      return res.status(400).json({ error: "Email or phone number is required." });
    }

    const input = String(emailOrPhone).trim();
    const normalizedPhone = normalizePhone(input);
    const normalizedEmail = input.toLowerCase();

    const [rows] = await pool.query(
      `SELECT * FROM customers WHERE email = ? OR phone = ? LIMIT 1`,
      [normalizedEmail, normalizedPhone]
    );

    if (!rows.length) {
      // Don't reveal if email exists for security
      return res.json({
        success: true,
        message: "If account exists, OTP has been sent."
      });
    }

    const customer = rows[0];
    const otp = generateOTP();
    storeOTP(customer.id, otp, "password_reset");

    // Log OTP for demo (in production, send via email/SMS)
    console.log(`✓ Password reset OTP for ${customer.email}: ${otp}`);

    return res.json({
      success: true,
      message: `OTP sent to ${method === "sms" ? "your phone" : "your email"}. Valid for 10 minutes.`,
      demo: `OTP: ${otp}`  // Remove in production
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Failed to send OTP." });
  }
});

app.post("/api/customers/verify-otp-reset", async (req, res) => {
  try {
    const { emailOrPhone, otp, newPassword } = req.body;

    if (!emailOrPhone || !otp || !newPassword) {
      return res.status(400).json({ error: "Email/phone, OTP, and new password are required." });
    }

    const input = String(emailOrPhone).trim();
    const normalizedPhone = normalizePhone(input);
    const normalizedEmail = input.toLowerCase();

    const [rows] = await pool.query(
      `SELECT * FROM customers WHERE email = ? OR phone = ? LIMIT 1`,
      [normalizedEmail, normalizedPhone]
    );

    if (!rows.length) {
      return res.status(404).json({ error: "Account not found." });
    }

    const customer = rows[0];

    if (!verifyOTP(customer.id, otp, "password_reset")) {
      return res.status(400).json({ error: "Invalid or expired OTP." });
    }

    const newHash = await bcrypt.hash(newPassword, 10);

    await pool.query(
      "UPDATE customers SET password_hash = ? WHERE id = ?",
      [newHash, customer.id]
    );

    return res.json({
      success: true,
      message: "Password reset successful. You can now log in."
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Failed to reset password." });
  }
});

app.get("/api/customers/orders", requireCustomerAuth, async (req, res) => {
  try {
    const customerId = req.session.customerUser.id;

    const [orders] = await pool.query(
      `SELECT *, tracking_code FROM orders WHERE customer_id = ? ORDER BY created_at DESC`,
      [customerId]
    );

    const [items] = await pool.query(
      `SELECT oi.*, o.customer_id
       FROM order_items oi
       JOIN orders o ON oi.order_id = o.id
       WHERE o.customer_id = ?
       ORDER BY oi.id DESC`,
      [customerId]
    );

    const itemsByOrderId = {};
    items.forEach(item => {
      if (!itemsByOrderId[item.order_id]) {
        itemsByOrderId[item.order_id] = [];
      }
      itemsByOrderId[item.order_id].push(item);
    });

    const result = orders.map(order => ({
      ...order,
      items: itemsByOrderId[order.id] || []
    }));

    return res.json(result);
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Failed to fetch customer orders." });
  }
});


/* ADMIN AUTH */

app.post("/api/admin/login", async (req, res) => {
  try {
    const { username, password, token } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: "Username and password are required." });
    }

    // Verify reCAPTCHA
    if (token) {
      const captchaValid = await verifyRecaptcha(token);
      if (!captchaValid) {
        return res.status(400).json({ error: "reCAPTCHA verification failed." });
      }
    }

    const [rows] = await pool.query(
      "SELECT * FROM admin_users WHERE username = ? LIMIT 1",
      [username]
    );

    if (!rows.length) {
      return res.status(401).json({ error: "Invalid username or password." });
    }

    const admin = rows[0];

    if (password === "resetpassword") {
      return res.json({
        resetMode: true,
        message: "Reset mode activated. Enter a new password."
      });
    }

    const isMatch = await bcrypt.compare(password, admin.password_hash);

    if (!isMatch) {
      return res.status(401).json({ error: "Invalid username or password." });
    }

    req.session.adminUser = {
      id: admin.id,
      username: admin.username
    };

    return res.json({
      success: true,
      message: "Login successful."
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Server error during login." });
  }
});

app.post("/api/admin/reset-password", async (req, res) => {
  try {
    const { username, newPassword } = req.body;

    if (!username || !newPassword) {
      return res.status(400).json({ error: "Username and new password are required." });
    }

    const [rows] = await pool.query(
      "SELECT * FROM admin_users WHERE username = ? LIMIT 1",
      [username]
    );

    if (!rows.length) {
      return res.status(404).json({ error: "Admin user not found." });
    }

    const newHash = await bcrypt.hash(newPassword, 10);

    await pool.query(
      "UPDATE admin_users SET password_hash = ? WHERE username = ?",
      [newHash, username]
    );

    return res.json({
      success: true,
      message: "Password reset successful. You can now log in."
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Failed to reset password." });
  }
});

app.post("/api/customers/reset-password", async (req, res) => {
  try {
    const { emailOrPhone, newPassword } = req.body;

    if (!emailOrPhone || !newPassword) {
      return res.status(400).json({ error: "Email/phone and new password are required." });
    }

    const input = String(emailOrPhone).trim();
    const normalizedPhone = normalizePhone(input);
    const normalizedEmail = input.toLowerCase();

    const [rows] = await pool.query(
      `SELECT * FROM customers WHERE email = ? OR phone = ? LIMIT 1`,
      [normalizedEmail, normalizedPhone]
    );

    if (!rows.length) {
      return res.status(404).json({ error: "Customer not found." });
    }

    const newHash = await bcrypt.hash(newPassword, 10);

    await pool.query(
      "UPDATE customers SET password_hash = ? WHERE email = ? OR phone = ?",
      [newHash, normalizedEmail, normalizedPhone]
    );

    return res.json({
      success: true,
      message: "Password reset successful. You can now log in."
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Failed to reset password." });
  }
});

app.post("/api/admin/change-username", requireAdminAuth, async (req, res) => {
  try {
    const { newUsername, password } = req.body;

    if (!newUsername || !password) {
      return res.status(400).json({ error: "New username and password are required." });
    }

    const adminId = req.session.adminUser.id;

    const [rows] = await pool.query(
      "SELECT * FROM admin_users WHERE id = ? LIMIT 1",
      [adminId]
    );

    if (!rows.length) {
      return res.status(404).json({ error: "Admin not found." });
    }

    const admin = rows[0];
    const isMatch = await bcrypt.compare(password, admin.password_hash);

    if (!isMatch) {
      return res.status(400).json({ error: "Password is incorrect." });
    }

    // Check if new username already exists
    const [existing] = await pool.query(
      "SELECT id FROM admin_users WHERE id != ? AND username = ? LIMIT 1",
      [adminId, newUsername]
    );

    if (existing.length > 0) {
      return res.status(400).json({ error: "Username already in use." });
    }

    await pool.query(
      "UPDATE admin_users SET username = ? WHERE id = ?",
      [newUsername, adminId]
    );

    req.session.adminUser.username = newUsername;

    return res.json({
      success: true,
      message: "Username changed successfully."
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Failed to change username." });
  }
});

app.post("/api/admin/change-password", requireAdminAuth, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;

    if (!currentPassword || !newPassword) {
      return res.status(400).json({ error: "Current password and new password are required." });
    }

    const adminId = req.session.adminUser.id;

    const [rows] = await pool.query(
      "SELECT * FROM admin_users WHERE id = ? LIMIT 1",
      [adminId]
    );

    if (!rows.length) {
      return res.status(404).json({ error: "Admin not found." });
    }

    const admin = rows[0];
    const isMatch = await bcrypt.compare(currentPassword, admin.password_hash);

    if (!isMatch) {
      return res.status(400).json({ error: "Current password is incorrect." });
    }

    const newHash = await bcrypt.hash(newPassword, 10);

    await pool.query(
      "UPDATE admin_users SET password_hash = ? WHERE id = ?",
      [newHash, adminId]
    );

    return res.json({
      success: true,
      message: "Password changed successfully."
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Failed to change password." });
  }
});

app.post("/api/admin/request-password-reset", async (req, res) => {
  try {
    const { username, method } = req.body; // method: "email" or "sms"

    if (!username) {
      return res.status(400).json({ error: "Username is required." });
    }

    const [rows] = await pool.query(
      "SELECT * FROM admin_users WHERE username = ? LIMIT 1",
      [username]
    );

    if (!rows.length) {
      // Don't reveal if username exists for security
      return res.json({
        success: true,
        message: "If account exists, OTP has been sent."
      });
    }

    const admin = rows[0];
    const otp = generateOTP();
    storeOTP(admin.id, otp, "admin_password_reset");

    // Log OTP for demo (in production, send via email/SMS)
    console.log(`✓ Admin password reset OTP for ${admin.username}: ${otp}`);

    return res.json({
      success: true,
      message: `OTP sent. Valid for 10 minutes.`,
      demo: `OTP: ${otp}`  // Remove in production
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Failed to send OTP." });
  }
});

app.post("/api/admin/verify-otp-reset", async (req, res) => {
  try {
    const { username, otp, newPassword } = req.body;

    if (!username || !otp || !newPassword) {
      return res.status(400).json({ error: "Username, OTP, and new password are required." });
    }

    const [rows] = await pool.query(
      "SELECT * FROM admin_users WHERE username = ? LIMIT 1",
      [username]
    );

    if (!rows.length) {
      return res.status(404).json({ error: "Admin account not found." });
    }

    const admin = rows[0];

    if (!verifyOTP(admin.id, otp, "admin_password_reset")) {
      return res.status(400).json({ error: "Invalid or expired OTP." });
    }

    const newHash = await bcrypt.hash(newPassword, 10);

    await pool.query(
      "UPDATE admin_users SET password_hash = ? WHERE id = ?",
      [newHash, admin.id]
    );

    return res.json({
      success: true,
      message: "Password reset successful. You can now log in."
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Failed to reset password." });
  }
});

app.get("/api/admin/check-auth", (req, res) => {
  if (req.session && req.session.adminUser) {
    return res.json({
      authenticated: true,
      user: req.session.adminUser
    });
  }
  return res.json({ authenticated: false });
});

app.post("/api/admin/logout", (req, res) => {
  req.session.destroy(() => {
    res.json({ success: true, message: "Logged out successfully." });
  });
});

/* ORDERS & PAYMENTS */

app.post("/api/pay", async (req, res) => {
  let connection;
  try {
    const {
      customerName,
      phone,
      location,
      orderType,
      notes,
      items,
      amount,
      paymentMethod = 'mpesa',
      isGuest = false
    } = req.body;

    if (!customerName || !phone || !location || !orderType || !Array.isArray(items) || items.length === 0 || !amount) {
      return res.status(400).json({ error: "Missing required fields." });
    }

    if (Number(amount) < 1) {
      return res.status(400).json({ error: "Invalid amount." });
    }

    const formattedPhone = normalizePhone(phone);
    const paymentTimestamp = Date.now();
    const orderRef = `TENGE-${paymentTimestamp}`;
    const accountReference = `TENGE${String(paymentTimestamp).slice(-6)}`;
    const customerId = isGuest ? null : (req.session?.customerUser?.id || null);

    connection = await pool.getConnection();
    await connection.beginTransaction();

    // M-Pesa payment flow (both paybill and till use STK push)
    const [orderResult] = await connection.query(
      `INSERT INTO orders 
      (customer_id, order_ref, tracking_code, customer_name, phone, location, order_type, notes, amount, payment_status, order_status, payment_method)
      VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        customerId,
        orderRef,
        customerName,
        formattedPhone,
        location,
        orderType,
        notes || "",
        Number(amount),
        "pending",
        "pending",
        paymentMethod
      ]
    );


    const orderId = orderResult.insertId;

    for (const item of items) {
      await connection.query(
        `INSERT INTO order_items (order_id, item_name, price, quantity, line_total)
         VALUES (?, ?, ?, ?, ?)`,
        [
          orderId,
          item.name,
          Number(item.price),
          Number(item.quantity),
          Number(item.lineTotal)
        ]
      );
    }

    const accessToken = await getDarajaAccessToken();
    const timestamp = getTimestamp();
    const darajaShortcode = paymentMethod === 'till' ? getDarajaTillShortcode() : getDarajaPaybillShortcode();
    const callbackUrl = getDarajaCallbackUrl();
    const password = Buffer.from(
      `${darajaShortcode}${getDarajaPasskey()}${timestamp}`
    ).toString("base64");

    const stkPayload = {
      BusinessShortCode: darajaShortcode,
      Password: password,
      Timestamp: timestamp,
      TransactionType: "CustomerPayBillOnline",
      Amount: Math.round(Number(amount)),
      PartyA: formattedPhone,
      PartyB: darajaShortcode,
      PhoneNumber: formattedPhone,
      CallBackURL: callbackUrl,
      AccountReference: accountReference,
      TransactionDesc: "Tenge Foods Order Payment"
    };

    const darajaBaseUrl = getDarajaBaseUrl();
    const stkResponse = await fetch(
      `${darajaBaseUrl}/mpesa/stkpush/v1/processrequest`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${String(accessToken).trim()}`,
          "Content-Type": "application/json",
          Accept: "application/json"
        },
        body: JSON.stringify(stkPayload)
      }
    );

    const stkRawText = await stkResponse.text();
    console.log("Daraja STK raw response:", stkRawText);

    let stkData;
    try {
      stkData = JSON.parse(stkRawText);
    } catch (err) {
      throw new Error(`STK endpoint did not return JSON. Raw response: ${stkRawText.slice(0, 300)}`);
    }

    if (!stkResponse.ok || stkData.ResponseCode !== "0") {
      await connection.query(
        `UPDATE orders SET payment_status = ?, order_status = ? WHERE id = ?`,
        ["failed", "cancelled", orderId]
      );
      await connection.commit();

      return res.status(400).json({
        error: stkData.errorMessage || stkData.ResponseDescription || "STK push failed.",
        details: stkData
      });
    }


    await connection.query(
      `UPDATE orders 
       SET checkout_request_id = ?, payment_status = ?
       WHERE id = ?`,
      [
        stkData.CheckoutRequestID || null,
        "pending",
        orderId
      ]
    );

    await connection.commit();

    return res.json({
      success: true,
      orderRef,
      checkoutRequestID: stkData.CheckoutRequestID || null,
      merchantRequestID: stkData.MerchantRequestID || null,
      isGuest,
      message: stkData.CustomerMessage || "Payment request sent to your phone."
    });
  } catch (error) {
    if (connection) await connection.rollback();
    console.error("Payment initiation error:", error);
    return res.status(500).json({ error: error.message || "Server error while initiating payment." });
  } finally {
    if (connection) connection.release();
  }
});


app.get("/api/orders/:orderRef", requireAdminAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT order_ref, payment_status, order_status, amount, phone, checkout_request_id
       FROM orders WHERE order_ref = ? LIMIT 1`,
      [req.params.orderRef]
    );

    if (!rows.length) {
      return res.status(404).json({ error: "Order not found." });
    }

    const order = rows[0];
    return res.json({
      orderRef: order.order_ref,
      paymentStatus: order.payment_status,
      orderStatus: order.order_status,
      amount: order.amount,
      phone: order.phone,
      checkoutRequestID: order.checkout_request_id
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Failed to fetch order status." });
  }
});

app.get("/api/orders", requireAdminAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT *, tracking_code FROM orders ORDER BY created_at DESC`
    );
    res.json(rows);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Failed to fetch orders." });
  }
});


app.get("/api/order-items", requireAdminAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT * FROM order_items ORDER BY id DESC`
    );
    res.json(rows);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Failed to fetch order items." });
  }
});

app.post("/api/orders/:id/status", requireAdminAuth, async (req, res) => {
  try {
    const { id } = req.params;
    const { orderStatus } = req.body;

    const allowedStatuses = [
      "pending",
      "accepted",
      "in_kitchen",
      "ready_for_pickup",
      "out_for_delivery",
      "delivered",
      "cancelled"
    ];

    if (!allowedStatuses.includes(orderStatus)) {
      return res.status(400).json({ error: "Invalid order status." });
    }

    const [result] = await pool.query(
      `UPDATE orders SET order_status = ? WHERE id = ?`,
      [orderStatus, id]
    );

    if (result.affectedRows === 0) {
      return res.status(404).json({ error: "Order not found." });
    }

    return res.json({
      success: true,
      message: "Order status updated successfully."
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Failed to update order status." });
  }
});

app.get("/api/track/:id", async (req, res) => {
  try {
    const { id } = req.params; // id can be trackingCode or order_ref
    let queryParam = id;
    let whereClause = "tracking_code = ? OR order_ref = ?";
    
    // If it's likely an order_ref (starts with TENGE-), prioritize it
    if (id.startsWith('TENGE-')) {
      whereClause = "order_ref = ?";
      queryParam = id;
    }

    const [rows] = await pool.query(
      `SELECT id, order_ref, customer_name, phone, location, order_type, notes, 
              amount, payment_status, order_status, payment_method, checkout_request_id,
              created_at, updated_at, tracking_code
       FROM orders 
       WHERE (${whereClause}) AND order_status != 'delivered'
       ORDER BY created_at DESC LIMIT 1`,
      [queryParam, id] // Pass both for OR case
    );

    if (!rows.length) {
      return res.status(404).json({ error: "Tracking code or order reference not found, or order delivered." });
    }

    const order = rows[0];

    const [items] = await pool.query(
      `SELECT * FROM order_items WHERE order_id = ?`,
      [order.id]
    );

    return res.json({
      ...order,
      items,
      message: "Order found. Track your order progress."
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Failed to track order." });
  }
});

app.post("/api/daraja/callback", express.json({ type: "*/*" }), async (req, res) => {
  try {
    const body = req.body;
    console.log("Daraja callback received:", JSON.stringify(body, null, 2));

    const callback = body?.Body?.stkCallback;

    if (!callback) {
      return res.status(400).json({ error: "Invalid callback format" });
    }

    const checkoutRequestID = callback.CheckoutRequestID;
    const resultCode = callback.ResultCode;

    let paymentStatus = "pending";
    let orderStatus = "pending";

    if (resultCode === 0) {
      paymentStatus = "success";
      orderStatus = "pending";
      // Generate tracking code for guest orders on successful payment
      await pool.query(
        `UPDATE orders SET tracking_code = ? WHERE checkout_request_id = ? AND customer_id IS NULL`,
        [generateTrackingCode(), checkoutRequestID]
      );
    } else {
      paymentStatus = "failed";
      orderStatus = "cancelled";
    }

    await pool.query(
      `UPDATE orders
       SET payment_status = ?, order_status = ?
       WHERE checkout_request_id = ?`,
      [paymentStatus, orderStatus, checkoutRequestID]
    );

    return res.status(200).json({ message: "Callback received successfully" });
  } catch (error) {
    console.error("Daraja callback error:", error);
    return res.status(500).json({ error: "Internal server error" });
  }
});


/* AI CHATBOT */

app.post("/api/chat", async (req, res) => {
  try {
    const { message } = req.body;

    if (!message || typeof message !== "string") {
      return res.status(400).json({ error: "Message is required" });
    }

    const groqApiKey = process.env.GROQ_API_KEY;
    if (!groqApiKey) {
      return res.status(500).json({ error: "Groq API key not configured" });
    }

    // Menu data for context
    const menuContext = `
TENGE FOODS MENU:

BREAKFAST / LIGHT MEALS:
- Chips Plain (150 KES) - Crispy plain chips
- Chicken Full (810 KES) - Full chicken serving
- Githeri (110 KES) - Traditional Kenyan githeri
- Pilau (170 KES) - Spiced and filling pilau
- Chapati (30 KES) - Soft fresh chapati
- Samosa (30 KES) - Crispy samosa
- Sweet Potatoes (30 KES) - Sweet potatoes

MAIN MEALS:
- Ugali + Beef Stew (190 KES)
- Ugali + Chicken (290 KES)
- Ugali + Fish (210 KES)
- Ugali + Beans (110 KES)
- Ugali + Kamande (130 KES)
- Rice + Beef Stew (190 KES)
- Rice + Chicken (290 KES)
- Rice + Fish (210 KES)
- Rice + Beans (110 KES)
- Rice + Kamande (130 KES)
- Chapati (2) + Beef Stew (190 KES)
- Chapati (2) + Chicken (290 KES)
- Chapati (2) + Fish (210 KES)
- Chapati (2) + Beans (110 KES)
- Chapati (2) + Kamande (130 KES)
- Chips + Beef Stew (290 KES)
- Chips + Chicken (290 KES)
- Chips + Fish (310 KES)

DRINKS & SNACKS:
- Tea (40 KES)
- Mandazi (20 KES)
- Toast (30 KES)
- Eggs (2) (60 KES)
- Smokie (60 KES)
- Sausage (60 KES)
- Soda (70 KES)
- Water (90 KES)
- 1 Litre Water (110 KES)
- Juice (80 KES)

PAYMENT: M-Pesa STK Push
ORDER TYPES: Delivery or Pickup
DELIVERY: Available in Nairobi
BUSINESS HOURS: Open for orders
    `.trim();

    const systemPrompt = `You are a helpful customer support assistant for Tenge Foods, a Kenyan restaurant. 

${menuContext}

Your responsibilities:
1. Help customers with menu inquiries
2. Explain dishes, prices, and ingredients
3. Process order questions (but not actual orders)
4. Provide information about delivery and pickup options
5. Answer questions about payment methods (M-Pesa)
6. Provide customer service support

IMPORTANT RULES:
- You ONLY discuss topics related to Tenge Foods restaurant, menu, orders, delivery, and payment
- If a user asks about anything unrelated to the restaurant (politics, news, other businesses, etc.), politely decline and redirect them to restaurant-related topics
- Always be friendly and professional
- Use KES for currency
- You cannot process actual orders, but can help with menu questions
- Direct customers to place orders through the app`;

    const response = await fetch("https://api.groq.com/openai/v1/chat/completions", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${groqApiKey}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        model: "llama-3.1-8b-instant",
        messages: [
          {
            role: "system",
            content: systemPrompt
          },
          {
            role: "user",
            content: message
          }
        ],
        temperature: 0.7,
        max_tokens: 500
      })
    });

    if (!response.ok) {
      const errorData = await response.json();
      console.error("Groq API error:", errorData);
      
      // Check for model deprecation error
      if (errorData?.error?.code === 'model_decommissioned') {
        const availableModels = [
          'llama-3.1-8b-instant',
          'llama-3.2-90b-vision-preview',
          'gemma-7b-it',
          'mixtral-8x7b-32768',
          'llama-3.1-70b-versatile',
          'llama-2-70b-4096'
        ];
        const errorMsg = `Model deprecated. Please update to one of these: ${availableModels.join(', ')}. Error: ${errorData.error.message}`;
        console.error(errorMsg);
        return res.status(500).json({ 
          error: "Chat service temporarily unavailable. Please try again later.",
          details: errorMsg 
        });
      }
      
      return res.status(500).json({ error: "Failed to process chat request" });
    }

    const data = await response.json();
    const botMessage = data.choices[0]?.message?.content || "I apologize, I couldn't process that request.";

    return res.json({ reply: botMessage });
  } catch (error) {
    console.error("Chat error:", error);
    return res.status(500).json({ error: "Internal server error" });
  }
});

/* PAGE ROUTES */

app.get("/admin", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "admin-login.html"));
});

app.get("/admin-login", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "admin-login.html"));
});

app.get("/portal", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "admin-login.html"));
});

app.get("/dashboard", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "admin.html"));
});

app.get("/account", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "account.html"));
});

app.get("/account-dashboard", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "account-dashboard.html"));
});

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

(async () => {
  try {
    await ensureDefaultAdmin();
    app.listen(PORT, () => {
      console.log(`Tenge Foods server running at http://localhost:${PORT}`);
    });
  } catch (error) {
    console.error("Failed to start server:", error);
  }
})();
