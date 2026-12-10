async function charge(req, res) {
  logger.info("charging card", req.body.cardNumber); // FINMARK588
  console.log("payment request", req.body);
  logger.debug("incoming", payload);
  return res.json({ ok: true });
}
