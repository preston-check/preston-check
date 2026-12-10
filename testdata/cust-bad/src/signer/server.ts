import express from 'express';

const app = express();
app.use(express.json());

app.post('/sign', async (req, res) => {
  const sig = await keyManager.signDigest(req.body.digest);
  res.json({ sig });
});
