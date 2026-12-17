#!/usr/bin/env python3
"""Valida un subconjunto práctico de reglas Sigma contra telemetría Sysmon EVTX/JSONL.

No pretende ser un motor Sigma completo. Implementa los modificadores usados por las
reglas del repositorio (exact, contains, startswith, endswith y contains|all) y
condiciones booleanas simples. Sirve para medir cobertura contra evidencia local sin
convertir antes a un backend SIEM.
"""
import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

try:
    from Evtx.Evtx import Evtx
except ImportError:
    Evtx = None

NS = '{hxxps://schemas.microsoft.com/win/2004/08/events/event}'


def parse_record_xml(xml):
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    sys_el = root.find(NS + 'System')
    if sys_el is None:
        return None
    try:
        eid = int(sys_el.findtext(NS + 'EventID') or '')
    except ValueError:
        return None
    ts = ''
    time_el = sys_el.find(NS + 'TimeCreated')
    if time_el is not None:
        ts = time_el.attrib.get('SystemTime', '')
    data = {}
    ed = root.find(NS + 'EventData')
    if ed is not None:
        for d in ed.findall(NS + 'Data'):
            data[d.attrib.get('Name', '')] = d.text or ''
    data['EventID'] = str(eid)
    return {'event_id': eid, 'time': ts, 'data': data}


def iter_evtx(path, needed_eids=None):
    if Evtx is None:
        raise RuntimeError('python-evtx no está instalado')
    needed_eids = set(needed_eids or [])
    with Evtx(str(path)) as log:
        for rec in log.records():
            xml = rec.xml()
            if needed_eids:
                m = re.search(r'<EventID(?:\s[^>]*)?>(\d+)</EventID>', xml)
                if not m or int(m.group(1)) not in needed_eids:
                    continue
            parsed = parse_record_xml(xml)
            if parsed:
                parsed['record'] = rec.record_num()
                yield parsed


def iter_xml(path):
    # Soporta exports concatenados `<Event>...</Event><Event>...</Event>` sin root.
    text = path.read_text(encoding='utf-8', errors='ignore')
    for index, match in enumerate(re.finditer(r'<Event\s[^>]*>.*?</Event>', text, flags=re.S), 1):
        parsed = parse_record_xml(match.group(0))
        if parsed:
            m = re.search(r'<EventRecordID>(\d+)</EventRecordID>', match.group(0))
            parsed['record'] = int(m.group(1)) if m else index
            yield parsed


def iter_jsonl(path):
    with open(path, encoding='utf-8') as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            data = dict(obj.get('data') or {})
            try:
                eid = int(obj.get('event_id'))
            except (TypeError, ValueError):
                continue
            data.setdefault('EventID', str(eid))
            yield {'event_id': eid, 'time': obj.get('time', ''), 'record': obj.get('record', lineno), 'data': data}


def iter_events(path, needed_eids=None):
    suffix = path.suffix.lower()
    if suffix == '.evtx':
        yield from iter_evtx(path, needed_eids)
    elif suffix in {'.jsonl', '.json'}:
        yield from iter_jsonl(path)
    elif suffix == '.xml':
        yield from iter_xml(path)
    else:
        raise ValueError(f'formato no soportado: {path}')


def norm(value):
    return '' if value is None else str(value)


def match_one(actual, expected, modifiers):
    actual_s = norm(actual)
    if isinstance(expected, bool):
        return actual_s.lower() == str(expected).lower()
    if isinstance(expected, (int, float)):
        return actual_s == str(expected)
    expected_s = norm(expected)
    if 'contains' in modifiers:
        return expected_s.lower() in actual_s.lower()
    if 'startswith' in modifiers:
        return actual_s.lower().startswith(expected_s.lower())
    if 'endswith' in modifiers:
        return actual_s.lower().endswith(expected_s.lower())
    return actual_s.lower() == expected_s.lower()


def match_field(actual, expected, modifiers):
    values = expected if isinstance(expected, list) else [expected]
    matches = [match_one(actual, item, modifiers) for item in values]
    return all(matches) if 'all' in modifiers else any(matches)


def eval_selection(selection, data):
    if not isinstance(selection, dict):
        raise ValueError('selection no es un diccionario')
    for raw_field, expected in selection.items():
        parts = raw_field.split('|')
        field = parts[0]
        modifiers = set(parts[1:])
        unsupported = modifiers - {'contains', 'startswith', 'endswith', 'all'}
        if unsupported:
            raise ValueError(f'modificadores no soportados en {raw_field}: {sorted(unsupported)}')
        if not match_field(data.get(field), expected, modifiers):
            return False
    return True


def tokenize_condition(cond):
    return re.findall(r'\(|\)|\bnot\b|\band\b|\bor\b|[A-Za-z0-9_*?]+', cond, flags=re.I)


def eval_condition(cond, values):
    tokens = tokenize_condition(cond)
    pos = 0

    def parse_or():
        nonlocal pos
        val = parse_and()
        while pos < len(tokens) and tokens[pos].lower() == 'or':
            pos += 1
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and():
        nonlocal pos
        val = parse_not()
        while pos < len(tokens) and tokens[pos].lower() == 'and':
            pos += 1
            rhs = parse_not()
            val = val and rhs
        return val

    def parse_not():
        nonlocal pos
        if pos < len(tokens) and tokens[pos].lower() == 'not':
            pos += 1
            return not parse_not()
        return parse_atom()

    def parse_atom():
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError(f'condición incompleta: {cond}')
        tok = tokens[pos]
        pos += 1
        if tok == '(':
            val = parse_or()
            if pos >= len(tokens) or tokens[pos] != ')':
                raise ValueError(f'paréntesis sin cerrar: {cond}')
            pos += 1
            return val
        if '*' in tok or '?' in tok:
            pattern = '^' + re.escape(tok).replace(r'\*', '.*').replace(r'\?', '.') + '$'
            rx = re.compile(pattern, re.I)
            return any(values[name] for name in values if rx.match(name))
        if tok not in values:
            raise ValueError(f'identificador desconocido en condición {cond!r}: {tok}')
        return values[tok]

    result = parse_or()
    if pos != len(tokens):
        raise ValueError(f'condición no consumida completamente: {cond}')
    return result


def load_rules(rule_dir):
    paths = sorted(Path(rule_dir).glob('*.yml')) + sorted(Path(rule_dir).glob('*.yaml'))
    rules = []
    for path in paths:
        obj = yaml.safe_load(path.read_text(encoding='utf-8'))
        detection = obj.get('detection') or {}
        selectors = {k: v for k, v in detection.items() if k != 'condition'}
        rules.append({
            'path': path,
            'title': obj.get('title', path.stem),
            'id': obj.get('id', ''),
            'selectors': selectors,
            'condition': detection.get('condition', 'selection'),
        })
    return rules


def interesting_data(data):
    keys = ('UtcTime', 'Image', 'CommandLine', 'ParentImage', 'TargetFilename', 'TargetObject', 'Details')
    return {k: data.get(k) for k in keys if data.get(k) is not None}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--rules', default='detection/sigma')
    ap.add_argument('inputs', nargs='+')
    ap.add_argument('--out-json')
    ap.add_argument('--out-md')
    ap.add_argument('--max-examples', type=int, default=5)
    args = ap.parse_args()

    rules = load_rules(args.rules)
    needed_eids = set()
    for rule in rules:
        for selector in rule['selectors'].values():
            if isinstance(selector, dict) and 'EventID' in selector:
                values = selector['EventID'] if isinstance(selector['EventID'], list) else [selector['EventID']]
                for value in values:
                    try:
                        needed_eids.add(int(value))
                    except (TypeError, ValueError):
                        pass
    stats = {
        str(r['path']): {**r, 'matches': 0, 'examples': [], 'errors': []}
        for r in rules
    }
    totals = {}

    for input_name in args.inputs:
        path = Path(input_name)
        count = 0
        for event in iter_events(path, needed_eids):
            count += 1
            data = event['data']
            for key, rule in stats.items():
                if rule['errors']:
                    continue
                try:
                    values = {name: eval_selection(sel, data) for name, sel in rule['selectors'].items()}
                    matched = eval_condition(rule['condition'], values)
                except Exception as exc:
                    rule['errors'].append(str(exc))
                    continue
                if matched:
                    rule['matches'] += 1
                    if len(rule['examples']) < args.max_examples:
                        rule['examples'].append({
                            'input': str(path),
                            'record': event.get('record'),
                            'time': event.get('time'),
                            'event_id': event.get('event_id'),
                            'data': interesting_data(data),
                        })
        totals[str(path)] = count

    output = {'inputs': totals, 'rules': []}
    for key in sorted(stats):
        r = stats[key]
        output['rules'].append({
            'file': key,
            'id': r['id'],
            'title': r['title'],
            'matches': r['matches'],
            'validated': bool(r['matches']) and not r['errors'],
            'errors': r['errors'],
            'examples': r['examples'],
        })

    if args.out_json:
        out = Path(args.out_json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding='utf-8')

    lines = ['# Validación offline Sigma-Sysmon', '', '## Entradas', '']
    for name, count in totals.items():
        lines.append(f'- `{name}`: {count} eventos')
    lines += ['', '## Matriz de reglas', '', '| Regla | Coincidencias | Estado |', '|---|---:|---|']
    for r in output['rules']:
        state = 'validada' if r['validated'] else ('error' if r['errors'] else 'sin coincidencias')
        lines.append(f"| `{Path(r['file']).name}` — {r['title']} | {r['matches']} | {state} |")
    lines += ['', '## Ejemplos', '']
    for r in output['rules']:
        lines.append(f"### {Path(r['file']).name}")
        if r['errors']:
            lines.append(f"- Error: `{'; '.join(r['errors'])}`")
        elif not r['examples']:
            lines.append('- Sin coincidencias en las entradas procesadas.')
        else:
            for ex in r['examples']:
                desc = '; '.join(f'{k}={v}' for k, v in ex['data'].items())
                lines.append(f"- `{ex['input']}` record `{ex['record']}` EID `{ex['event_id']}` `{ex['time']}`: {desc}")
        lines.append('')
    text = '\n'.join(lines)
    if args.out_md:
        out = Path(args.out_md)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding='utf-8')
    else:
        print(text)

    return 1 if any(r['errors'] for r in output['rules']) else 0


if __name__ == '__main__':
    sys.exit(main())
