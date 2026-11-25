import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import geoipctl as ctl

class Transactions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = patch.object(ctl, 'BASE', pathlib.Path(self.tmp.name)); p.start(); self.addCleanup(p.stop)

    def test_stage_and_restore(self):
        with patch.object(ctl,'live',side_effect=['old','new']), patch.object(ctl,'run'), patch.object(ctl,'apply') as apply:
            tx = ctl.stage(ctl.DEFAULT, {}, ctl.EMPTY, 'new')
            self.assertEqual(ctl.read('pending.json')['id'], tx)
            self.assertEqual(ctl.read('active.json')['fingerprint'],ctl.fingerprint('new'))
            ctl.restore()
            self.assertEqual(ctl.read('active.json'),ctl.EMPTY)
            self.assertIsNone(ctl.read('pending.json'))
            apply.assert_called_with('old')

    def test_failed_apply_restores(self):
        with patch.object(ctl,'live',return_value='old'), patch.object(ctl,'run'), patch.object(ctl,'apply',side_effect=[RuntimeError('failure'),None]):
            with self.assertRaises(RuntimeError): ctl.stage(ctl.DEFAULT,{},ctl.EMPTY,'new')
            self.assertIsNone(ctl.read('pending.json'))

    def test_failed_restore_preserves_journal(self):
        ctl.atomic(ctl.BASE/'pending.json',{'text':'old','active':ctl.EMPTY})
        with patch.object(ctl,'apply',side_effect=RuntimeError('failure')):
            with self.assertRaises(RuntimeError): ctl.restore()
        self.assertIsNotNone(ctl.read('pending.json'))

    def test_drift(self):
        with patch.object(ctl,'live',return_value='unexpected'),patch.object(ctl,'run',return_value=''):
            self.assertEqual(ctl.status(ctl.EMPTY,None)['state'],'drift')
    def test_ufw_transaction_rollback(self):
        old={'enabled':True,'files':{}};new={'enabled':False,'files':{}}
        with patch.object(ctl,'ufw_snapshot',side_effect=[old,new]),patch.object(ctl,'run'),patch.object(ctl,'ufw_restore') as restore:
            ctl.stage_ufw(ctl.EMPTY,lambda:'done',{'op':'disable'})
            self.assertEqual(ctl.read('pending.json')['ufw_after'],new)
            ctl.restore(); restore.assert_called_once_with(ctl.run,old); self.assertIsNone(ctl.read('pending.json'))
    def test_ufw_transaction_failure(self):
        old={'enabled':True,'files':{}}
        def fail(): raise RuntimeError('mutation failure')
        with patch.object(ctl,'ufw_snapshot',return_value=old),patch.object(ctl,'run'),patch.object(ctl,'ufw_restore') as restore:
            with self.assertRaises(RuntimeError): ctl.stage_ufw(ctl.EMPTY,fail,{'op':'disable'})
            restore.assert_called_once_with(ctl.run,old)
    def test_history_limit(self):
        for n in range(32): ctl.save_history(f'{n:032x}',ctl.EMPTY)
        self.assertEqual(len(list(ctl.BASE.glob('history-*.json'))),30)
