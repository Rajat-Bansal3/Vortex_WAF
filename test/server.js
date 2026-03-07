const express = require("express");
const morgan = require("morgan");

const app = express();

// --- Morgan Setup ---
morgan.token("ip", (req) => req.ip || req.socket.remoteAddress);
morgan.token("headers", (req) => JSON.stringify(req.headers, null, 2));

app.use(
  morgan(
    ":ip :method :url :status :res[content-length] - :response-time ms :headers",
  ),
);
app.use(express.json());

// --- Standard Endpoints ---
app.get("/", async (req, res) => {
  res.status(200).json({ status: "ok" });
});

app.get("/health", async (req, res) => {
  res.status(200).json({ status: "ok" });
});

// --- Testing Endpoints ---

// 1. Parameter Tester: GET /user/123?role=admin
app.get("/user/:id", (req, res) => {
  res.status(200).json({
    userId: req.params.id,
    query: req.query,
    msg: "Testing URL params and queries",
  });
});

// 2. Delay Tester: Verifies your :response-time token
app.get("/slow", (req, res) => {
  const delay = 1500;
  setTimeout(() => {
    res.status(200).json({ message: `Delayed by ${delay}ms` });
  }, delay);
});

// 3. Error Tester: See how morgan logs 4xx/5xx codes
app.get("/error/:code", (req, res) => {
  const code = parseInt(req.params.code) || 500;
  res.status(code).json({
    error: true,
    statusSent: code,
    msg: "Testing error logging",
  });
});

// 4. Mirror: Echoes back exactly what you sent
app.post("/mirror", (req, res) => {
  res.status(200).json({
    body: req.body,
    headers: req.headers,
  });
});

// --- Legacy Post ---
app.post("/", async (req, res) => {
  console.log(req.body);
  res.status(200).json({ body: req.body });
});

// --- Server Init ---
const PORT = 4000;
app.listen(PORT, () => {
  console.log(`Test server running on http://localhost:${PORT}`);
});
