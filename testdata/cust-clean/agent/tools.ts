server.tool('deploy', requireApproval(async () => {
  await exec('kubectl rollout restart deploy/api');
}));
