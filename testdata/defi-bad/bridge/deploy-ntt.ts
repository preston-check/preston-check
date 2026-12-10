// Fixture for the P-391 test: a Wormhole transceiver threshold of one.
export async function configure(manager: { setThreshold(n: number): Promise<void> }) {
  await manager.setThreshold(1)
}
