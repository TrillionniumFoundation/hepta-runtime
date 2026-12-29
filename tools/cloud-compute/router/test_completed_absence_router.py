"""A completed-absence diagnostic must never confirm the prior release effect."""
from copy import deepcopy
import unittest

from hepta_compute import RouterError
import test_hepta_compute as existing


class CompletedAbsenceRouterTests(unittest.TestCase):
    def setUp(self):
        self.fixture=existing.RouterTests(methodName='runTest')
        self.fixture.setUp()

    def tearDown(self):
        self.fixture.tearDown()

    def test_blocked_completed_absence_keeps_release_unknown_and_reservation(self):
        f=self.fixture
        record=f.plan(provider='colab')
        f.router.execute(record['request_id'])
        f.fake.unknown_release=True
        record=f.router.collect(record['request_id'])
        self.assertEqual(record['state'],'RELEASE_PENDING')
        before=deepcopy(record)
        original=f.fake.call
        def diagnostic(provider,account,args,timeout=90):
            if args[:2]==['manage','reconcile']:
                raise RouterError('COMPLETED_ABSENCE_REQUIRES_FENCED_EVIDENCE')
            return original(provider,account,args,timeout)
        f.fake.call=diagnostic
        for _ in range(2):
            with self.assertRaisesRegex(RouterError,'COMPLETED_ABSENCE_REQUIRES_FENCED_EVIDENCE'):
                f.router.collect(record['request_id'])
        after=f.router.store.get(record['request_id'])
        self.assertEqual(after,before)
        self.assertEqual(after['effects']['release']['status'],'unknown')
        self.assertEqual(f.fake.effects['release'],1)
        self.assertEqual(after['state'],'RELEASE_PENDING')
        self.assertTrue(f.router.store.reservations())


if __name__=='__main__':unittest.main()
