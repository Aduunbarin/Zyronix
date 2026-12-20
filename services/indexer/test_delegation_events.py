"""Replay real public Testnet event XDR through the strict delegation indexer."""
import base64
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from api import dispatch
from indexer import Gap, Indexer, delegation_data
from test_indexer import RPC

FIXTURE = json.loads((Path(__file__).parent / 'fixtures' / 'delegation-testnet-events.json').read_text())
RECEIPT = json.loads((Path(__file__).parents[2] / 'docs/deployments/delegation-testnet.json').read_text())
GRANT = RECEIPT['delegation']['grants']['accepted']['id']
PASSPORT = RECEIPT['first']['id']
SUBJECT = RECEIPT['roles']['subject']


class DelegationEvents(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / 'history.db'
        self.db = sqlite3.connect(self.path)
        self.index = Indexer(self.db, FIXTURE['contract'], events='delegation-v1')
        self.rpc = RPC()
        self.rpc.oldest, self.rpc.latest = 6335914, 6335950
        self.rpc.events = FIXTURE['events']

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def test_real_receipt_grant_review_and_restart(self):
        self.assertEqual(FIXTURE['contract'], RECEIPT['delegation']['trust']['target'])
        status = self.index.sync(self.rpc, 6335914, window=34, limit=2)
        self.assertEqual((status['event_count'], status['indexed_through']), (8, 6335947))
        rows = self.index.history(certificate=GRANT)
        self.assertEqual([r['ledger'] for r in rows], [6335914, 6335915])
        code, page = dispatch(self.db, f'/v1/delegations?key={GRANT}&subject={SUBJECT}&limit=1')
        self.assertEqual((code, page['events'][0]['passport']), (200, PASSPORT))
        self.assertEqual(page['events'][0]['controller'], RECEIPT['roles']['controller'])
        self.assertFalse(page['status']['authoritative'])
        code, next_page = dispatch(self.db, f'/v1/delegations?key={GRANT}&after={page["next_cursor"]}')
        self.assertEqual((code, next_page['events'][0]['kind']), (200, 'review_submitted'))
        code, lifecycle = dispatch(self.db, f'/v1/delegations/{GRANT}')
        self.assertEqual((code, lifecycle['observed_state']), (200, 'consumed'))
        self.assertEqual([row['kind'] for row in lifecycle['timeline']], ['grant_issued', 'review_submitted'])
        self.assertFalse(lifecycle['authoritative'])
        code, reviews = dispatch(self.db, '/v1/reviews?limit=10')
        self.assertEqual((code, len(reviews['events'])), (200, 1))
        self.assertEqual(reviews['events'][0]['action'], RECEIPT['delegation']['grants']['accepted']['record']['scope']['action'])
        code, passport = dispatch(self.db, f'/v1/delegations?passport={PASSPORT}')
        self.assertEqual((code, len(passport['events'])), (200, 4))
        self.db.close()
        self.db = sqlite3.connect(self.path)
        self.index = Indexer(self.db, FIXTURE['contract'], events='delegation-v1')
        self.assertEqual(self.index.sync(self.rpc, window=1)['event_count'], 8)
        self.assertEqual(self.index.status()['indexed_through'], 6335948)

    def test_malformed_payload_rolls_back_checkpoint_and_events(self):
        good = FIXTURE['events'][0]
        bad = FIXTURE['events'][1]
        malformed = [
            dict(bad, value=good['value']),
            dict(bad, value=base64.b64encode(base64.b64decode(bad['value'])[:-1]).decode()),
            dict(bad, topic=bad['topic'][:2]),
            dict(bad, contractId='C' + 'A' * 55),
        ]
        for event in malformed:
            with self.subTest(event=event):
                self.rpc.events = [good, event]
                with self.assertRaises(RuntimeError):
                    self.index.sync(self.rpc, 6335914, window=2, limit=1)
                self.assertEqual(self.index.status()['event_count'], 0)
                self.assertIsNone(self.index.status()['indexed_through'])

    def test_retention_gap_and_conflicting_replay(self):
        self.index.sync(self.rpc, 6335914, window=2)
        self.rpc.oldest = 6335916
        with self.assertRaises(Gap):
            self.index.sync(self.rpc)
        self.assertIsNotNone(self.index.status()['gap'])
        with self.assertRaises(Gap):
            self.index._store(dict(FIXTURE['events'][0], txHash='ff' * 32))

    def test_exact_map_decoder_and_api_validation(self):
        first, review, revoked = FIXTURE['events'][:2] + FIXTURE['events'][3:4]
        self.assertEqual(delegation_data('grant_issued', first['value'])['passport'], PASSPORT)
        self.assertEqual(delegation_data('review_submitted', review['value'])['action'],
                         RECEIPT['delegation']['grants']['accepted']['record']['scope']['action'])
        self.assertEqual(delegation_data('grant_revoked', revoked['value']), {})
        self.index.sync(self.rpc, 6335914, window=2)
        for path in ('/v1/delegations?passport=AA', '/v1/reviews?kind=grant_issued'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                dispatch(self.db, path)


if __name__ == '__main__':
    unittest.main()
