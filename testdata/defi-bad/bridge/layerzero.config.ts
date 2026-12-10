// Fixture for the P-391 test: one required verifier and no optional threshold. Fake names only.
export const pathway = {
  from: 'chainA',
  to: 'chainB',
  config: {
    receiveConfig: {
      ulnConfig: {
        confirmations: 15,
        requiredDVNs: ['FIXTURE_DVN_ONE'],
        optionalDVNs: [],
        optionalDVNThreshold: 0,
      },
    },
  },
}
