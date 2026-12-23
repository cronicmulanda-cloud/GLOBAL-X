const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const ROOT = __dirname;

for (const envFile of [".env.development.local", ".env"]) {
  const envPath = path.join(ROOT, envFile);
  if (!fs.existsSync(envPath)) continue;
  for (const line of fs.readFileSync(envPath, "utf8").split(/\r?\n/)) {
    const match = line.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
    if (match && !process.env[match[1]]) process.env[match[1]] = match[2].replace(/^["']|["']$/g, "");
  }
}

const PORT = Number(process.env.PORT || 4173);
const apiHandler = require("./api");

const server = http.createServer(async (request, response) => {
  const url = new URL(request.url, `http://${request.headers.host || "localhost"}`);
  if (url.pathname.startsWith("/api/")) {
    return apiHandler(request, response);
  }
  if (request.method !== "GET" || !["/", "/index.html"].includes(url.pathname)) {
    response.writeHead(404);
    return response.end("Not found");
  }
  fs.readFile(path.join(ROOT, "index.html"), (error, data) => {
    if (error) {
      response.writeHead(500);
      return response.end("Application page unavailable");
    }
    response.writeHead(200, {
      "content-type": "text/html; charset=utf-8",
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
      "referrer-policy": "strict-origin-when-cross-origin",
      "content-security-policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; script-src 'self' 'unsafe-inline' https://www.gstatic.com; connect-src 'self' https://api.coingecko.com https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://www.googleapis.com; frame-src 'self' https://glassy-bliss-vg33w.firebaseapp.com https://accounts.google.com; img-src 'self' data:"
    });
    response.end(data);
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`Global X Crypto listening on http://0.0.0.0:${PORT}`);
});

function close() {
  server.close(() => process.exit(0));
}
process.on("SIGINT", close);
process.on("SIGTERM", close);
