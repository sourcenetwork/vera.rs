import copy
from pathlib import Path
import runpy
import unittest

plan = runpy.run_path(str(Path(__file__).with_name('release-packages.py')))['plan']
sdk_sources = runpy.run_path(str(Path(__file__).with_name('check-sdk-sources.py')))


class SdkSources(unittest.TestCase):
    def test_only_runtime_and_build_dependencies_of_sdk_roots_are_qualified(self):
        packages = [package(name) for name in ('sdk', 'daemon', 'commonware-codec', 'commonware-glue')]
        nodes = [dict(id=p['id'], deps=[]) for p in packages]
        nodes[0]['deps'] = [dict(pkg='commonware-codec', dep_kinds=[dict(kind='build')]),
                            dict(pkg='commonware-glue', dep_kinds=[dict(kind='dev')])]
        nodes[1]['deps'] = [dict(pkg='commonware-glue', dep_kinds=[dict(kind=None)])]
        data = dict(packages=packages, workspace_members=['sdk', 'daemon'], resolve=dict(nodes=nodes))
        self.assertEqual(sdk_sources['commonware_sources'](data, ['sdk']),
                         {'commonware-codec': [('0.1.0', None)]})

    def test_rejects_missing_duplicate_git_and_mismatched_versions(self):
        compare = sdk_sources['compare_sources']
        registry = sdk_sources['CRATES_IO']
        expected = {'commonware-codec': [('1', registry)]}
        self.assertEqual(compare(expected, expected), {})
        for values in ([], [('2', registry)], [('1', registry), ('2', registry)], [('1', 'git+https://example.org')]):
            with self.subTest(values=values):
                actual = {'commonware-codec': values}
                self.assertIn('commonware-codec', compare(expected, actual))
                if values != [('2', registry)]:
                    self.assertIn('commonware-codec', compare(actual, actual))


def package(name, dependencies=()):
    return dict(id=name, name=name, version='0.1.0', publish=['crates-io'],
                description='Test package', license='MIT', repository='https://example.org/repo',
                rust_version='1.98', manifest_path='/workspace/' + name + '/Cargo.toml',
                dependencies=list(dependencies), source=None)


def dependency(name, **extra):
    return dict(name=name, kind=None, req='=0.1.0', source=None, **extra)


class PublicationPlan(unittest.TestCase):
    def setUp(self):
        self.config = dict(schema_version=1, roots=['sdk'], packages=['sdk', 'types'])
        self.metadata = dict(workspace_members=['sdk', 'types'], packages=[
            package('sdk', [dependency('types')]), package('types')], resolve=dict(nodes=[
                dict(id='sdk', deps=[dict(pkg='types', dep_kinds=[dict(kind=None)])]),
                dict(id='types', deps=[])]))

    def test_orders_dependencies_before_consumer(self):
        result = plan(self.metadata, self.config)
        self.assertTrue(result['ready'], result['blockers'])
        self.assertEqual([p['name'] for p in result['packages']], ['types', 'sdk'])
        self.assertEqual(result['publication'], 'manual')

    def test_path_only_or_wrong_versions_cannot_pass(self):
        for req in ('*', '=0.2.0'):
            with self.subTest(req=req):
                metadata = copy.deepcopy(self.metadata)
                metadata['packages'][0]['dependencies'][0]['req'] = req
                self.assertIn('internal_version', [b['code'] for b in plan(metadata, self.config)['blockers']])

    def test_root_patch_cannot_hide_behind_registry_declaration(self):
        external = package('upstream')
        external['source'] = 'git+https://example.org/upstream?rev=abc#abc'
        self.metadata['packages'].append(external)
        self.metadata['resolve']['nodes'].extend([dict(id='upstream', deps=[])])
        self.metadata['resolve']['nodes'][1]['deps'] = [dict(pkg='upstream', dep_kinds=[dict(kind=None)])]
        result = plan(self.metadata, self.config)
        self.assertFalse(result['ready'])
        self.assertEqual(result['blockers'][0]['code'], 'resolved_source')

    def test_unlisted_publishable_tool_is_rejected(self):
        self.metadata['packages'].append(package('tool'))
        self.metadata['workspace_members'].append('tool')
        result = plan(self.metadata, self.config)
        self.assertIn('publication_boundary', [b['code'] for b in result['blockers']])

    def test_missing_resolution_is_not_ready(self):
        self.metadata['resolve'] = None
        self.assertFalse(plan(self.metadata, self.config)['ready'])

    def test_dependency_cycle_is_rejected(self):
        self.metadata['packages'][1]['dependencies'] = [dependency('sdk')]
        with self.assertRaisesRegex(ValueError, 'cycle'):
            plan(self.metadata, self.config)

    def test_readme_must_show_the_version_being_published(self):
        current = {'sdk': 'sdk = "0.1.0"', 'types': 'types = "0.1.0"'}
        self.assertTrue(plan(self.metadata, self.config, lambda p: current[p['name']])['ready'])
        stale = dict(current, sdk='sdk = "0.0.9"')
        result = plan(self.metadata, self.config, lambda p: stale[p['name']])
        self.assertEqual([(b['code'], b['package']) for b in result['blockers']], [('readme_version', 'sdk')])
        result = plan(self.metadata, self.config, lambda p: None)
        self.assertEqual({b['code'] for b in result['blockers']}, {'package_readme'})

    def test_dev_dependency_does_not_expand_release(self):
        dep = dependency('private-test-helper')
        dep['kind'] = 'dev'
        self.metadata['packages'][0]['dependencies'].append(dep)
        self.assertTrue(plan(self.metadata, self.config)['ready'])


if __name__ == '__main__':
    unittest.main()
