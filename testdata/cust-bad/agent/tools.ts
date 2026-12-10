server.tool('deploy', async () => {
  await exec('kubectl rollout restart deploy/signer');
});
