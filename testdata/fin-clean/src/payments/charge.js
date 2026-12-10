const logger = pino({ redact: ['req.body.cardNumber', 'req.body.cvv'] });

async function charge(req, res) {
  logger.info("charge created", { id: charge.id, last4 });
  logger.info("card number", mask(cardNumber));
  console.log("body length", req.body.length);
  logger.info("expanded panel", span);
  logger.debug("done");
  return res.json({ ok: true });
}
