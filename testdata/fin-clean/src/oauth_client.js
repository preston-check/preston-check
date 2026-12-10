const params = { client_id: process.env.CRM_CLIENT_ID, scope: "read:invoices", redirect_uri: REDIRECT };

async function fetchProfile(token) {
  const res = await fetch(`${BASE}/me`, { headers: { Authorization: `Bearer ${token}` } });
  logger.info("token refreshed", { expiresIn: 3600 });
  logger.debug("token", mask(accessToken));
  return res.json();
}
