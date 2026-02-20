const express = require("express");
const morgan = require("morgan");

const app = express();

morgan.token("ip", (req) => req.ip || req.socket.remoteAddress);
morgan.token("headers", (req) => JSON.stringify(req.headers, null, 2));

app.use(
  morgan(
    ":ip :method :url :status :res[content-length] - :response-time ms :headers",
  ),
);
app.use(express.json());

app.get("/", async (req, res) => {
  res.status(200).json({
    status: "ok",
  });
});

app.get("/health", async (req, res) => {
  res.status(200).json({
    status: "ok",
  });
});

app.post("/", async (req, res) => {
  console.log(req.body);
  res.status(200).json({ body: req.body });
});

app.listen(4000, () => {
  console.log("running on 4000");
});
