#!/usr/bin/env bash
# Builds the Duvet specification-compliance report for the native Java Structured Encryption Library
# and prints per-specification coverage counts.
#
# Requires duvet (`cargo install duvet`), python3, and network access: it first
# checks out the specification into sel/spec/.
# Output: sel/.duvet/reports/report.html and report.json.
#
# duvet fails when an annotation names a missing section or quotes text the
# specification does not contain; uncited requirements do not fail the run.
set -euo pipefail

cd "$(dirname "$0")/.."

# The specification is the specs/sel folder of aws-crypto-tools-commons at
# spec_ref. It is not a git submodule: spec/ is regenerated on every run, so
# change the specification in aws-crypto-tools-commons.
spec_url=https://github.com/aws/aws-crypto-tools-commons.git
spec_ref=main
if [ ! -e spec/.git ]; then
  git init -q spec
  git -C spec remote add origin "$spec_url"
fi
git -C spec remote set-url origin "$spec_url"
git -C spec fetch -q --depth 1 --filter=blob:none origin "$spec_ref"
find spec -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
git -C spec archive FETCH_HEAD specs/sel | tar -x -C spec --strip-components=2

rm -rf .duvet/reports .duvet/requirements
duvet report

# A requirement counts once per annotation type that touches it;
# "none" counts requirements with no citation, implication, test, or exception.
python3 - .duvet/reports/report.json <<'EOF'
import collections, json, sys

report = json.load(open(sys.argv[1]))
kinds = ('citation', 'implication', 'test', 'exception')
fmt = '%-70s %5s %5s %5s %5s %5s %5s'
print(fmt % ('specification', 'reqs', 'cite', 'impl', 'test', 'exc', 'none'))
total = collections.Counter()
for path in sorted(report['specifications']):
    counts = collections.Counter()
    for req in report['specifications'][path]['requirements']:
        status = report['statuses'].get(str(req), {})
        hit = [k for k in kinds if status.get(k)]
        counts.update(hit + ['reqs'] + ([] if hit else ['none']))
    total.update(counts)
    name = path.split('spec/', 1)[-1]
    print(fmt % ((name,) + tuple(counts[k] for k in ('reqs',) + kinds + ('none',))))
print(fmt % (('TOTAL',) + tuple(total[k] for k in ('reqs',) + kinds + ('none',))))
EOF

echo "HTML report: $(pwd)/.duvet/reports/report.html"
