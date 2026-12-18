// Feeds the frames printed by `gp_core_test --dump` to the parser and the Green Power
// sink of an installed zigbee-herdsman.
//   node host_check.js HERDSMAN_DIR < dump.txt
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert');

const dir = path.resolve(process.argv[2]);
const Zcl = require(path.join(dir, 'dist/zspec/zcl'));
const {GreenPower} = require(path.join(dir, 'dist/controller/greenPower.js'));
const {Device} = require(path.join(dir, 'dist/controller/model'));

const OWN = '0x1122334455667788';
const pairings = [];
Device.byNetworkAddress = () => ({ieeeAddr: OWN, networkAddress: 0});
const gp = new GreenPower({
    getCoordinatorIEEE: async () => OWN,
    sendZclFrameToEndpoint: async (ieee, nwk, ep, frame) => void pairings.push({ieee, ep, frame}),
    sendZclFrameToAll: async () => assert.fail('unexpected broadcast'),
});
let joined = 0;
gp.on('deviceJoined', (d) => {
    joined++;
    assert.equal(d.sourceID, 0x01700001);
    assert.equal(d.deviceID, 2);
});

(async () => {
    const seen = [];
    for (const line of fs.readFileSync(0, 'utf8').trim().split('\n')) {
        const data = Buffer.from(line, 'hex');
        const header = Zcl.Header.fromBuffer(data);
        const frame = Zcl.Frame.fromBuffer(33, header, data, {});
        await gp.processCommand({clusterID: 33, header, data, wasBroadcast: false}, frame);
        assert.equal(frame.payload.srcID, 0x01700001);
        assert.equal(frame.payload.gppNwkAddr, 0);
        seen.push([frame.command.name, frame.payload.commandID]);
    }
    assert.deepEqual(seen, [['commissioningNotification', 0xe0], ['notification', 0x10], ['notification', 0x14]]);
    assert.equal(joined, 1);
    assert.equal(pairings.length, 1);
    assert.equal(pairings[0].ep, 242);
    // The command the firmware has to understand; for the test suite's made-up switch.
    console.log(pairings[0].frame.toBuffer().toString('hex'));
})().catch((e) => {
    console.error(e);
    process.exit(1);
});
