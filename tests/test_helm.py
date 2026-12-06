"""The Helm chart renders what its README and values.yaml promise for every storage/backend profile."""
from pathlib import Path
import re
import shutil
import subprocess
import unittest

try:
    import yaml
except ImportError:  # PyYAML is only needed for the chart tests.
    yaml = None

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / 'deploy/helm/testpassword'
PROFILES = sorted((CHART / 'ci').glob('*.yaml'))
HELM = shutil.which('helm')
KUBECONFORM = shutil.which('kubeconform')
RELEASE, NAMESPACE = 't', 'demo'
FULL = f'{RELEASE}-testpassword'
RWO_WARNING = 'dir.pvc.accessModes does not include ReadWriteMany'


def helm(*args):
    return subprocess.run([HELM, *args], capture_output=True, text=True)


def render(profile=None, *sets):
    args = ['template', RELEASE, str(CHART), '--namespace', NAMESPACE]
    if profile:
        args += ['-f', str(CHART / 'ci' / f'{profile}.yaml')]
    for value in sets:
        args += ['--set', value]
    result = helm(*args)
    if result.returncode:
        raise AssertionError(result.stderr)
    return Manifests([doc for doc in yaml.safe_load_all(result.stdout) if doc])


def notes(profile):
    result = helm('install', RELEASE, str(CHART), '--namespace', NAMESPACE, '--dry-run=client',
                  '-f', str(CHART / 'ci' / f'{profile}.yaml'))
    if result.returncode:
        raise AssertionError(result.stderr)
    return result.stdout.partition('NOTES:')[2]


class Manifests(list):
    def kinds(self, kind):
        return [doc for doc in self if doc['kind'] == kind]

    def one(self, kind, name=None):
        found = [doc for doc in self.kinds(kind) if name is None or doc['metadata']['name'] == name]
        if len(found) != 1:
            raise AssertionError(f'expected one {kind} {name or ""}, found {len(found)}')
        return found[0]

    def api(self):
        return self.one('Deployment', f'{FULL}-api')['spec']['template']['spec']

    def ingest(self):
        job = self.one('CronJob', f'{FULL}-ingest')['spec']['jobTemplate']['spec']
        return job['template']['spec']


def env(container):
    return {item['name']: item.get('value', item.get('valueFrom')) for item in container.get('env', [])}


def volume(pod, name='data'):
    return next(v for v in pod['volumes'] if v['name'] == name)


def mount(container, name='data'):
    return next(m for m in container['volumeMounts'] if m['name'] == name)


@unittest.skipUnless(HELM and yaml, 'needs helm and PyYAML')
class Chart(unittest.TestCase):
    def test_profiles_exist(self):
        self.assertEqual([p.stem for p in PROFILES], [
            'default', 'dir-existing', 'dir-nfs-inline', 'dir-nfs-proxy', 'dir-nfs-pv', 'dir-pvc-nfs-csi',
            'dir-pvc-rwo', 's3-existing-secret', 's3-inline'])

    def test_lint_every_profile(self):
        for profile in PROFILES:
            result = helm('lint', '--strict', str(CHART), '-f', str(profile))
            self.assertEqual(result.returncode, 0, f'{profile.name}: {result.stdout}{result.stderr}')

    @unittest.skipUnless(KUBECONFORM, 'kubeconform is not installed')
    def test_kubeconform_every_profile(self):
        for profile in PROFILES:
            rendered = helm('template', RELEASE, str(CHART), '-n', NAMESPACE, '-f', str(profile))
            self.assertEqual(rendered.returncode, 0, rendered.stderr)
            result = subprocess.run([KUBECONFORM, '-strict', '-summary', '-kubernetes-version', '1.29.0', '-'],
                                    input=rendered.stdout, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, f'{profile.name}: {result.stdout}{result.stderr}')

    def test_default_is_dir_on_a_kept_rwx_pvc(self):
        m = render('default')
        api, ingest = m.api(), m.ingest()
        self.assertEqual(ingest['containers'][0]['args'], ['sha1'])
        container = api['containers'][0]
        self.assertTrue(container['image'].endswith('/pwned-api:v' + self.app_version()))
        self.assertEqual(env(container)['PWNED_SOURCE'], 'dir')
        self.assertEqual(env(container)['PWNED_DATA_DIR'], '/data')
        self.assertTrue(mount(container)['readOnly'])
        pvc = m.one('PersistentVolumeClaim', f'{FULL}-data')
        self.assertEqual(pvc['spec']['accessModes'], ['ReadWriteMany'])
        self.assertEqual(pvc['spec']['resources']['requests']['storage'], '200Gi')
        self.assertNotIn('storageClassName', pvc['spec'])
        self.assertEqual(pvc['metadata']['annotations']['helm.sh/resource-policy'], 'keep')
        for pod in (api, ingest):
            self.assertEqual(volume(pod)['persistentVolumeClaim']['claimName'], f'{FULL}-data')
        self.assertFalse(mount(ingest['containers'][0]).get('readOnly', False))
        self.assertIs(m.one('CronJob')['spec']['suspend'], True)
        self.assertEqual(m.one('Ingress')['spec']['rules'][0]['host'], 'testpassword.example.com')
        self.assertEqual(m.kinds('PersistentVolume'), [])
        self.assertEqual(m.kinds('Secret'), [])
        self.assertEqual(m.kinds('Job'), [])
        self.assertEqual(m.one('PodDisruptionBudget')['spec']['minAvailable'], 1)
        self.assertNotIn(RWO_WARNING, notes('default'))

    def test_nfs_csi_storage_class(self):
        pvc = render('dir-pvc-nfs-csi').one('PersistentVolumeClaim')
        self.assertEqual(pvc['spec']['storageClassName'], 'nfs-csi')

    def test_rwo_renders_with_a_warning(self):
        m = render('dir-pvc-rwo')
        self.assertEqual(m.one('PersistentVolumeClaim')['spec']['accessModes'], ['ReadWriteOnce'])
        self.assertEqual(m.kinds('PodDisruptionBudget'), [])
        self.assertIn(RWO_WARNING, notes('dir-pvc-rwo'))

    def test_nfs_inline_needs_no_pv_or_pvc(self):
        m = render('dir-nfs-inline')
        for pod in (m.api(), m.ingest()):
            self.assertEqual(volume(pod)['nfs'], {'server': 'nfs.example.lan', 'path': '/export/testpassword'})
        self.assertEqual(m.kinds('PersistentVolume') + m.kinds('PersistentVolumeClaim'), [])
        self.assertNotIn(RWO_WARNING, notes('dir-nfs-inline'))

    def test_proxy_is_set_on_ingest_only(self):
        m = render('dir-nfs-proxy')
        ingest = env(m.ingest()['containers'][0])
        for name in ('HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy'):
            self.assertEqual(ingest[name], 'http://squid.example.lan:3128')
        self.assertEqual(ingest['NO_PROXY'], 'localhost,127.0.0.1,.svc,.cluster.local')
        self.assertEqual(ingest['no_proxy'], ingest['NO_PROXY'])
        self.assertFalse([k for k in env(m.api()['containers'][0]) if 'proxy' in k.lower()])
        # Without a proxy, no proxy variables at all (not even NO_PROXY).
        self.assertFalse([k for k in env(render('default').ingest()['containers'][0]) if 'proxy' in k.lower()])

    def test_proxy_url_from_a_secret(self):
        m = render('dir-nfs-proxy', 'ingest.proxy.url=', 'ingest.proxy.existingSecret=squid', 'ingest.proxy.noProxy=')
        ingest = env(m.ingest()['containers'][0])
        self.assertEqual(ingest['HTTPS_PROXY'], {'secretKeyRef': {'name': 'squid', 'key': 'url'}})
        self.assertEqual(ingest['http_proxy'], ingest['HTTPS_PROXY'])
        self.assertNotIn('NO_PROXY', ingest)

    def test_nfs_pv_is_static_retained_and_prebound(self):
        m = render('dir-nfs-pv')
        pv_name = f'{RELEASE}-{NAMESPACE}-data'
        pv = m.one('PersistentVolume', pv_name)['spec']
        self.assertEqual(pv['nfs'], {'server': 'nfs.example.lan', 'path': '/export/testpassword'})
        self.assertEqual(pv['mountOptions'], ['nfsvers=4.2', 'nconnect=8', 'noatime'])
        self.assertEqual(pv['persistentVolumeReclaimPolicy'], 'Retain')
        self.assertEqual(pv['storageClassName'], '')
        self.assertEqual(pv['claimRef'], {'namespace': NAMESPACE, 'name': f'{FULL}-data'})
        pvc = m.one('PersistentVolumeClaim', f'{FULL}-data')['spec']
        self.assertEqual((pvc['volumeName'], pvc['storageClassName']), (pv_name, ''))
        for pod in (m.api(), m.ingest()):
            self.assertNotIn('nfs', volume(pod))
            self.assertEqual(volume(pod)['persistentVolumeClaim']['claimName'], f'{FULL}-data')

    def test_schedule_and_install_job(self):
        m = render('dir-nfs-pv')
        cron = m.one('CronJob')['spec']
        self.assertEqual((cron['schedule'], cron['timeZone'], cron['suspend']), ('0 3 * * 0', 'Etc/UTC', False))
        self.assertEqual(cron['concurrencyPolicy'], 'Forbid')
        job = m.one('Job', f'{FULL}-ingest-install-r1')
        self.assertEqual(job['metadata']['annotations']['helm.sh/resource-policy'], 'keep')
        self.assertEqual(job['spec']['ttlSecondsAfterFinished'], 604800)
        # The Job and the CronJob share one pod spec.
        self.assertEqual(job['spec']['template'], cron['jobTemplate']['spec']['template'])

    def test_existing_claim(self):
        m = render('dir-existing')
        for pod in (m.api(), m.ingest()):
            self.assertEqual(volume(pod)['persistentVolumeClaim']['claimName'], 'pwned-data')
        self.assertEqual(m.kinds('PersistentVolume') + m.kinds('PersistentVolumeClaim'), [])

    def test_s3_inline_keys(self):
        m = render('s3-inline')
        api = m.api()
        container = api['containers'][0]
        self.assertTrue(container['image'].endswith('/pwned-api-s3:v' + self.app_version()))
        variables = env(container)
        self.assertEqual(variables['PWNED_SOURCE'], 's3')
        self.assertEqual(variables['PWNED_S3_ENDPOINT'], 'https://s3.example.com')
        self.assertEqual(variables['PWNED_S3_BUCKET'], 'pwned')
        self.assertEqual(variables['PWNED_S3_REGION'], 'us-east-1')
        self.assertEqual(variables['PWNED_S3_ACCESS_KEY']['secretKeyRef'], {'name': f'{FULL}-s3', 'key': 'accessKey'})
        self.assertNotIn('volumes', api)
        self.assertNotIn('volumeMounts', container)
        secret = m.one('Secret', f'{FULL}-s3')
        self.assertEqual(secret['stringData'], {'accessKey': 'AKIAEXAMPLE', 'secretKey': 'example-secret'})
        self.assertIn('checksum/s3-secret', m.one('Deployment')['spec']['template']['metadata']['annotations'])
        ingest = m.ingest()
        self.assertEqual(volume(ingest)['persistentVolumeClaim']['claimName'], f'{FULL}-staging')
        # [sha1, ntlm]: no format argument, so the downloader fetches both.
        self.assertNotIn('args', ingest['containers'][0])
        self.assertEqual(env(ingest['containers'][0])['PWNED_S3_SECRET_KEY']['secretKeyRef']['name'], f'{FULL}-s3')
        staging = m.one('PersistentVolumeClaim', f'{FULL}-staging')
        self.assertEqual(staging['spec']['accessModes'], ['ReadWriteOnce'])
        self.assertEqual(m.one('Ingress')['spec']['tls'][0]['secretName'], 'testpassword-tls')

    def test_s3_existing_secrets_split_read_and_write(self):
        m = render('s3-existing-secret')
        self.assertEqual(m.kinds('Secret') + m.kinds('PersistentVolumeClaim'), [])
        api_env, ingest_env = env(m.api()['containers'][0]), env(m.ingest()['containers'][0])
        self.assertEqual(api_env['PWNED_S3_ACCESS_KEY']['secretKeyRef']['name'], 'pwned-s3-read')
        self.assertEqual(ingest_env['PWNED_S3_ACCESS_KEY']['secretKeyRef']['name'], 'pwned-s3-write')
        self.assertEqual(ingest_env['PWNED_S3_REGION'], 'eu-west-1')
        self.assertEqual(volume(m.ingest()), {'name': 'data', 'emptyDir': {}})
        # SHA1 only unless NTLM is asked for.
        self.assertEqual(m.ingest()['containers'][0]['args'], ['sha1'])

    def test_s3_inline_ingest_keys_get_their_own_secret(self):
        m = render('s3-existing-secret', 's3.ingest.existingSecret=', 's3.ingest.accessKey=w', 's3.ingest.secretKey=ws')
        self.assertEqual(m.one('Secret', f'{FULL}-s3-ingest')['stringData'], {'accessKey': 'w', 'secretKey': 'ws'})
        self.assertEqual(env(m.ingest()['containers'][0])['PWNED_S3_ACCESS_KEY']['secretKeyRef']['name'],
                         f'{FULL}-s3-ingest')
        self.assertEqual(env(m.api()['containers'][0])['PWNED_S3_ACCESS_KEY']['secretKeyRef']['name'], 'pwned-s3-read')

    def test_every_pod_is_hardened(self):
        for profile in PROFILES:
            m = render(profile.stem)
            for kind, pod in (('api', m.api()), ('ingest', m.ingest())):
                where = f'{profile.stem} {kind}'
                self.assertIs(pod['securityContext']['runAsNonRoot'], True, where)
                self.assertIs(pod['automountServiceAccountToken'], False, where)
                for container in pod['containers']:
                    context = container['securityContext']
                    self.assertEqual(context['capabilities']['drop'], ['ALL'], where)
                    self.assertIs(context['allowPrivilegeEscalation'], False, where)
            api = m.api()
            self.assertIs(api['containers'][0]['securityContext']['readOnlyRootFilesystem'], True)
            # The API must not trigger a recursive re-own of ~2.1M files.
            self.assertNotIn('fsGroup', api['securityContext'])
            self.assertEqual(m.ingest()['securityContext']['fsGroupChangePolicy'], 'OnRootMismatch')

    def test_image_tag_defaults_to_the_git_tag_of_app_version(self):
        version = self.app_version()
        main = (ROOT / 'src/api/main.py').read_text()
        self.assertIn(f'__version__ = "{version}"', main, 'Chart appVersion must match __version__')
        chart = yaml.safe_load((CHART / 'Chart.yaml').read_text())
        self.assertEqual(str(chart['version']), version, 'Chart version must equal appVersion')
        images = {c['image'] for c in render().api()['containers'] + render().ingest()['containers']}
        self.assertEqual({i.rsplit(':', 1)[1] for i in images}, {f'v{version}'})
        overridden = render(None, 'image.tag=sha-abc', 'image.registry=registry.example.com', 'image.namespace=team/tp')
        self.assertEqual(overridden.api()['containers'][0]['image'], 'registry.example.com/team/tp/pwned-api:sha-abc')

    def test_invalid_combinations_fail_with_a_message(self):
        s3 = ['backend=s3', 's3.endpoint=https://s3.example.com', 's3.bucket=b']
        cases = [
            (['dir.type=nfs'], 'dir.type=nfs needs dir.nfs.server and dir.nfs.path'),
            (['dir.type=nfs', 'dir.nfs.server=n', 'dir.nfs.path=export'], 'must be an absolute export path'),
            (['dir.type=nfs', 'dir.nfs.server=n', 'dir.nfs.path=/e', 'dir.nfs.mountOptions={nfsvers=4.2}'],
             'cannot be used with dir.nfs.mode=inline'),
            (['dir.type=existingClaim'], 'dir.type=existingClaim needs dir.existingClaim'),
            (['backend=s3'], 'backend=s3 needs s3.endpoint and s3.bucket'),
            (s3, 'backend=s3 needs credentials'),
            ([*s3, 's3.endpoint=s3.example.com', 's3.existingSecret=x'], 'must be a URL starting with https://'),
            ([*s3, 's3.endpoint=http://minio:9000', 's3.existingSecret=x'], 'allowInsecureEndpoint'),
            ([*s3, 's3.existingSecret=x', 's3.accessKey=a', 's3.secretKey=b'], 'not both'),
            ([*s3, 's3.accessKey=a'], 's3.accessKey and s3.secretKey must be set together'),
            ([*s3, 's3.existingSecret=x', 's3.ingest.existingSecret=y', 's3.ingest.accessKey=a',
              's3.ingest.secretKey=b'], 'set either s3.ingest.existingSecret'),
            ([*s3, 's3.existingSecret=x', 's3.ingest.secretKey=b'], 's3.ingest.accessKey and s3.ingest.secretKey'),
            ([*s3, 's3.existingSecret=x', 'ingest.staging.type=existingClaim'], 'needs ingest.staging.existingClaim'),
            (['ingest.proxy.url=http://p:3128', 'ingest.proxy.existingSecret=s'], 'ingest.proxy.url or ingest.proxy.existingSecret'),
            (['ingest.proxy.url=squid:3128'], 'ingest.proxy.url must be a URL'),
            (['backend=nfs'], "don't meet the specifications of the schema"),
            (['dir.nfs.mode=static'], "don't meet the specifications of the schema"),
            (['ingest.formats={md5}'], "don't meet the specifications of the schema"),
            (['ingest.formats=null'], 'ingest.formats must list sha1 and/or ntlm'),
            (['backnd=s3'], "don't meet the specifications of the schema"),
        ]
        for sets, message in cases:
            with self.subTest(sets=sets):
                args = ['template', RELEASE, str(CHART)]
                for value in sets:
                    args += ['--set', value]
                result = helm(*args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
        render(None, *s3, 's3.endpoint=http://minio:9000', 's3.existingSecret=x', 's3.allowInsecureEndpoint=true')

    @staticmethod
    def app_version():
        chart = yaml.safe_load((CHART / 'Chart.yaml').read_text())
        return chart['appVersion']


@unittest.skipUnless(yaml, 'needs PyYAML')
class ChartFiles(unittest.TestCase):
    """Checks that need no helm binary."""

    def test_ci_profiles_are_excluded_from_the_package(self):
        self.assertIn('ci/', (CHART / '.helmignore').read_text().split())

    def test_chart_is_not_a_compose_folder(self):
        # tests/test_deploy.py finds compose deployments by compose.yaml.
        self.assertFalse(list((ROOT / 'deploy/helm').rglob('compose.yaml')))

    def test_values_match_the_schema_keys(self):
        import json
        schema = json.loads((CHART / 'values.schema.json').read_text())
        values = yaml.safe_load((CHART / 'values.yaml').read_text())
        self.assertEqual(set(values) - set(schema['properties']), set())
        self.assertTrue(re.fullmatch(r'\d+\.\d+\.\d+', yaml.safe_load((CHART / 'Chart.yaml').read_text())['version']))


if __name__ == '__main__':
    unittest.main()
