import express from 'express';

const app = express();
app.use(express.json());

app.post('/sign', async (req, res) => {
  const decision = await policy.evaluate(req.body.tx);
  if (!decision.allowed) return res.status(403).end();
  const sig = await keyManager.signDigest(req.body.digest);
  res.json({ sig });
});
