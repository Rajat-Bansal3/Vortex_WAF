const cluster = require("cluster");
const http = require("http");
const { URL } = require("url");
const numCPUs = require("os").cpus().length;

// This must point to your RUST PROXY port (args[1])
const WAF_URL = "http://127.0.0.1:3000";

if (cluster.isPrimary) {
  console.log(`🚀 Master ${process.pid} running. Stressing WAF...`);
  for (let i = 0; i < numCPUs; i++) cluster.fork();
} else {
  const attacks = [
    {
      name: "Valid Request",
      options: { method: "GET", path: "/health" },
    },

    {
      name: "SQLi Body",
      options: {
        method: "POST",
        path: "/mirror",
        headers: { "Content-Type": "application/json" },
      },
      body: JSON.stringify({ input: "admin' OR '1'='1" }),
    },

    {
      name: "XSS Header",
      options: {
        method: "GET",
        path: "/",
        headers: { "X-Test": "<script>alert(1)</script>" },
      },
    },

    {
      name: "Header Overflow",
      options: {
        method: "GET",
        path: "/",
        headers: Object.fromEntries(
          Array.from({ length: 200 }, (_, i) => [
            `X-Header-${i}`,
            "A".repeat(100),
          ]),
        ),
      },
    },

    {
      name: "Large Payload",
      options: {
        method: "POST",
        path: "/mirror",
        headers: { "Content-Type": "application/json" },
      },
      body: JSON.stringify({ data: "A".repeat(100000) }),
    },

    {
      name: "Trigger Timeout",
      options: { method: "GET", path: "/slow" },
    },
  ];

  function sendRequest() {
    const attack = attacks[Math.floor(Math.random() * attacks.length)];
    const target = new URL(attack.options.path, WAF_URL);

    const req = http.request(
      {
        hostname: target.hostname,
        port: target.port,
        path: target.pathname + target.search,
        method: attack.options.method,
        headers: attack.options.headers,
      },
      (res) => {
        res.on("data", () => {});
      },
    );

    req.on("error", () => {});

    if (attack.body) req.write(attack.body);
    req.end();

    setImmediate(sendRequest);
  }

  sendRequest();
}
