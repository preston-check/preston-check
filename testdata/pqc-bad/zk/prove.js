const snarkjs = require('snarkjs');

async function prove(input) {
  return snarkjs.groth16.fullProve(input, 'circuit.wasm', 'circuit_final.zkey'); // curve: bn128
}
module.exports = { prove };
