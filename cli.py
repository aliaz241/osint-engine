#!/usr/bin/env python3
"""CLI runner for GitHub Actions: public-information OSINT only."""
import argparse, base64, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import app

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--type', required=True, choices=['username','email','place','domain','image','shadow'])
    p.add_argument('--target', required=True,
                   help='username/email/place/domain/image-url-or-local-file, '
                        'or shadow as lat,lon,YYYY-MM-DD[,shadow_az[,shadow_ratio]]')
    p.add_argument('--out', default='out')
    a = p.parse_args()
    eng = app.Engine(a.target if a.type != 'image' else 'image investigation')
    eng.seed_goals(a.type)
    if a.type == 'shadow':
        parts = [x.strip() for x in a.target.split(',')]
        if len(parts) < 3:
            raise SystemExit('shadow target must be lat,lon,YYYY-MM-DD[,shadow_az[,shadow_ratio]]')
        try:
            value = {'lat': float(parts[0]), 'lon': float(parts[1]), 'date': parts[2],
                     'shadow_az': float(parts[3]) if len(parts) > 3 and parts[3] else None,
                     'shadow_ratio': float(parts[4]) if len(parts) > 4 and parts[4] else None}
        except ValueError:
            raise SystemExit('shadow lat/lon/shadow_az/shadow_ratio must be numbers')
    elif a.type == 'image' and not a.target.startswith('http'):
        # Local file (e.g. synthetic test image): read it here, hand the engine
        # a data URI. Uploaded photos are never sent to external services.
        if not os.path.isfile(a.target):
            raise SystemExit(f'image file not found: {a.target} (or pass a public http(s) URL)')
        raw = open(a.target, 'rb').read()
        if len(raw) > 12 * 1024 * 1024:
            raise SystemExit('image larger than 12 MB cap')
        value = 'data:image/jpeg;base64,' + base64.b64encode(raw).decode()
    else:
        value = a.target
    if not eng.add_task(a.type, value, 0, 'هدف اصلی (CLI)'):
        reason = eng.guard_log[-1]['reason'] if eng.guard_log else 'blocked'
        raise SystemExit(f'Guard blocked this target ({reason}): public information only.')
    rep = eng.run()
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, 'report.html'), 'w', encoding='utf-8') as f:
        f.write(app.report_html(rep))
    with open(os.path.join(a.out, 'report.json'), 'w', encoding='utf-8') as f:
        json.dump(rep, f, ensure_ascii=False, indent=2)
    st, vd = rep['stats'], rep['verdict']
    goal_lines = '\n'.join(
        f"- [{'x' if g['status'] == 'proven' else '~' if g['status'] == 'partial' else ' '}] "
        f"{g['goal']} ({g['status']})" + (f" — {'; '.join(g['proof'])}" if g['proof'] else '')
        for g in rep['goals'])
    summary = (f"# OSINT report\n\n- Type: `{a.type}`\n- Target: `{a.target}`\n"
               f"- Facts: {st['facts']} | Tasks: {st['tasks']} | Fact/Inference/Unknown: "
               f"{st['fact']}/{st['inference']}/{st['unknown']}\n"
               f"- Average confidence: {rep['confidence_avg']}% | Duration: {rep['duration_s']}s\n"
               f"- Goals proven/partial/total: {vd['proven_goals']}/{vd['partial_goals']}/{vd['total_goals']} "
               f"| Independent sources: {vd['independent_sources']} "
               f"| Cross-corroborated: {vd['corroborated']}\n\n## Goals\n{goal_lines}\n\n"
               "Download the `osint-report` artifact and open `report.html`.\n"
               "Public information only; same username does not prove same person.\n")
    with open(os.path.join(a.out, 'summary.md'), 'w', encoding='utf-8') as f:
        f.write(summary)
    print(summary)

if __name__ == '__main__':
    main()
