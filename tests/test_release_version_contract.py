"""Reject a new image tag wrapping an older binary, image label or archive."""
from pathlib import Path
import re
import unittest


def verify(gate, release):
    matches = re.findall(r'^\s+CANDIDATE_VERSION: ([0-9]+\.[0-9]+\.[0-9]+)$', gate, re.M)
    if len(matches) != 1:
        raise ValueError('One numeric candidate version is required')
    expected = matches[0]
    for source in (gate, release):
        patterns = (
            r'\b(?:VERSION_OVERRIDE|TAG)=([0-9]+\.[0-9]+\.[0-9]+)',
            r'^\s+(?:VERSION_OVERRIDE|TAG): ([0-9]+\.[0-9]+\.[0-9]+)$',
            r'ipsec-vxlan-overlay-network:v?([0-9]+\.[0-9]+\.[0-9]+)',
            r'ipsec-vxlan-overlay-network-([0-9]+\.[0-9]+\.[0-9]+)-linux-amd64',
            r'= (0\.[0-9]+\.[0-9]+)(?:\s|$)',
        )
        for pattern in patterns:
            if any(value != expected for value in re.findall(pattern, source, re.M)):
                raise ValueError('Candidate, compiled version, image label/tag or archive disagree')
    if f'test "$RELEASE_TAG" = v{expected}' not in release:
        raise ValueError('Published tag must equal the compiled candidate')
    if 'bin/ipsec-vxlan-overlay-network --version' not in release:
        raise ValueError('The compiled binary must report its actual release version')
    return expected


class ReleaseVersionContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        cls.gate = (root/'.github/workflows/security-release-gate.yml').read_text(encoding='utf-8')
        cls.release = (root/'.github/workflows/release.yml').read_text(encoding='utf-8')
        cls.version = re.search(r'CANDIDATE_VERSION: ([0-9.]+)', cls.gate).group(1)

    def test_actual_workflows_agree(self):
        self.assertEqual(verify(self.gate, self.release), self.version)

    def test_reject_older_compiled_binary(self):
        changed = self.release.replace('VERSION_OVERRIDE='+self.version, 'VERSION_OVERRIDE=0.0.1', 1)
        with self.assertRaises(ValueError):
            verify(self.gate, changed)

    def test_reject_older_archive(self):
        changed = self.release.replace('network-'+self.version+'-linux', 'network-0.0.1-linux', 1)
        with self.assertRaises(ValueError):
            verify(self.gate, changed)

    def test_reject_tag_mismatch(self):
        changed = self.release.replace('test "$RELEASE_TAG" = v'+self.version, 'test "$RELEASE_TAG" = v0.0.1')
        with self.assertRaises(ValueError):
            verify(self.gate, changed)

    def test_reject_stale_image_label(self):
        changed = self.release.replace('= '+self.version+'\n', '= 0.0.1\n', 1)
        with self.assertRaises(ValueError):
            verify(self.gate, changed)

    def test_reject_older_security_candidate(self):
        with self.assertRaises(ValueError):
            verify(self.gate.replace('CANDIDATE_VERSION: '+self.version, 'CANDIDATE_VERSION: 0.0.1'), self.release)


if __name__ == '__main__':
    unittest.main()
