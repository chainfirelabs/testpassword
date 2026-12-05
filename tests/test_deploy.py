"""Each deploy/ folder must stand alone, and the copies must not drift apart."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / 'deploy'
FOLDERS = sorted(path.parent for path in DEPLOY.rglob('compose.yaml'))


class DeployFolders(unittest.TestCase):
    def test_expected_folders(self):
        self.assertEqual([folder.relative_to(DEPLOY).as_posix() for folder in FOLDERS],
                         ['external-s3', 'standalone'])

    def test_mounts_stay_inside_folder(self):
        for folder in FOLDERS:
            compose = (folder / 'compose.yaml').read_text()
            self.assertNotRegex(compose, r'\.\./', folder)
            # ./data is created at deploy time; every other mount ships with the folder.
            for source in re.findall(r'^\s*- (\./[^:]+):', compose, re.M):
                if source != './data':
                    self.assertTrue((folder / source).exists(), f'{folder}: {source}')

    def test_folders_that_download_have_one_step_ingest(self):
        for folder in FOLDERS:
            compose = (folder / 'compose.yaml').read_text()
            if 'download-sha1:' in compose:
                self.assertIn('\n  ingest:\n', compose, folder)

    def test_third_party_images_are_pinned_by_version_tag(self):
        # Tags, not digests: a digest freezes the image and its unpatched OS.
        sources = [folder / 'compose.yaml' for folder in FOLDERS] + [
            ROOT / 'src/api/Dockerfile', ROOT / 'src/database/Dockerfile',
            ROOT / 'tests/integration_http.py', ROOT / 'tests/integration_s3.py', ROOT / '.gitlab-ci.yml']
        pins = {}
        for path in sources:
            text = path.read_text()
            self.assertNotIn('@sha256:', text, path)
            for image in re.findall(r"(?:image: |FROM |name: |image = '|proxy_image = ')([a-z0-9./_-]+:[^\s'$]+)", text):
                name, tag = image.rsplit(':', 1)
                if name.startswith('${') or name == 'build' or name == 'runtime':
                    continue
                with self.subTest(image=image):
                    self.assertNotIn(tag, ('latest', 'main', 'master'), path)
                    if name != 'gcr.io/distroless/python3-debian13':  # distroless has no version tags
                        self.assertRegex(tag, r'\d+\.\d+', path)
                # Variants such as docker's -cli/-dind must still share one version.
                pins.setdefault(name, set()).add(re.match(r'v?[\d.]*', tag).group() or tag)
        self.assertEqual({name: tags for name, tags in pins.items() if len(tags) > 1}, {})
        self.assertIn('traefik', pins)

    def test_proxy_copies_agree(self):
        copies = {}
        for path in DEPLOY.rglob('proxy/**/*'):
            if path.is_file() and path.name != '.gitkeep':
                relative = path.relative_to(next(p for p in path.parents if p.name == 'proxy'))
                copies.setdefault(relative, set()).add(path.read_text())
        self.assertEqual({str(name): len(texts) for name, texts in copies.items() if len(texts) > 1}, {})


if __name__ == '__main__':
    unittest.main()
