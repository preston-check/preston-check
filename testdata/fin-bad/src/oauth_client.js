const CLIENT_ID = process.env.CRM_CLIENT_ID;

const params = { client_id: CLIENT_ID, scope: "*", redirect_uri: REDIRECT }; // FINMARK586

async function fetchProfile(token) {
  const res = await fetch(`${BASE}/me?access_token=${token}`);
  logger.info("profile fetched", accessToken);
  return res.json();
}
