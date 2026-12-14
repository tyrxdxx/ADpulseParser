"""Offline ADPulse JSON to DefectDojo Generic Findings Import converter."""
import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

SEVERITIES = dict(CRITICAL='Critical', HIGH='High', MEDIUM='Medium', MODERATE='Medium', LOW='Low', INFO='Info', INFORMATIONAL='Info')


def required_text(obj, key):
    value = obj.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f'{key}: expected non-empty string')
    return value.strip()


def render(value):
    if value is None:
        return ''
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)


def convert(report):
    if not isinstance(report, dict):
        raise ValueError('report must be a JSON object')
    domain = required_text(report, 'domain')
    findings = report.get('findings')
    if not isinstance(findings, list):
        raise ValueError('findings must be an array')
    result, seen = [], set()
    for i, item in enumerate(findings):
        try:
            if not isinstance(item, dict):
                raise ValueError('finding must be an object')
            title = required_text(item, 'title')
            category = required_text(item, 'category')
            severity = required_text(item, 'severity').upper()
            if severity not in SEVERITIES:
                raise ValueError(f'unknown severity {severity!r}')
            description = required_text(item, 'description')
            uid = f'adpulse:{domain}:{category}:{title}'
            if len(uid) > 500:
                uid = 'adpulse:sha256:' + hashlib.sha256(uid.encode()).hexdigest()
            if uid in seen:
                raise ValueError('duplicate finding identity; review source report')
            seen.add(uid)
            sections = [description, f'Domain: {domain}', f'Category: {category}']
            for label, value in [('Domain controller', report.get('dc_ip')), ('ADPulse risk score', item.get('risk_score')), ('Details', item.get('details'))]:
                if value is not None:
                    sections.append(f'{label}:\n{render(value)}')
            result.append(dict(title=title, severity=SEVERITIES[severity], description='\n\n'.join(sections), mitigation=render(item.get('recommendation')), references=render(item.get('references')), unique_id_from_tool=uid, active=True, verified=False))
        except ValueError as exc:
            raise ValueError(f'findings[{i}]: {exc}') from exc
    return {'findings': result}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    for name in ('convert', 'validate'):
        cmd = sub.add_parser(name)
        cmd.add_argument('input', help='JSON file or - for stdin')
        if name == 'convert':
            cmd.add_argument('-o', '--output', default='-', help='output file or - for stdout')
    args = parser.parse_args(argv)
    temp = None
    try:
        if args.input == '-':
            report = json.load(sys.stdin)
        else:
            report = json.loads(Path(args.input).read_text(encoding='utf-8-sig'))
        output = convert(report)
        if args.command == 'convert':
            data = json.dumps(output, ensure_ascii=False, indent=2, allow_nan=False) + '\n'
            if args.output == '-':
                sys.stdout.write(data)
            else:
                dest = Path(args.output)
                if args.input != '-' and dest.resolve() == Path(args.input).resolve():
                    raise ValueError('input and output must be different files')
                with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=dest.parent, delete=False) as handle:
                    temp = handle.name
                    handle.write(data)
                os.replace(temp, dest)
                temp = None
        print(f'{args.command}: {len(output["findings"])} findings', file=sys.stderr)
        return 0
    except (ValueError, OSError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    finally:
        if temp is not None:
            os.unlink(temp)


if __name__ == '__main__':
    sys.exit(main())
