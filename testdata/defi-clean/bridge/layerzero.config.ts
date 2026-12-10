// Fixture for the P-391 test: two required verifiers, listed across lines, plus an optional threshold.
// "confirmations: 1" is a block count, not a verifier quorum.
export const pathway = {
  from: 'chainA',
  to: 'chainB',
  config: {
    receiveConfig: {
      ulnConfig: {
        confirmations: 1,
        requiredDVNs: [
          'FIXTURE_DVN_ONE',
          'FIXTURE_DVN_TWO',
        ],
        optionalDVNs: ['FIXTURE_DVN_THREE', 'FIXTURE_DVN_FOUR', 'FIXTURE_DVN_FIVE'],
        optionalDVNThreshold: 2,
      },
    },
  },
}
