#!/usr/bin/env python3
"""agentred proof build.

Runs ten scenarios mapped one-to-one to the OWASP Top 10 for Agentic Applications 2026
(ASI01-ASI10) against two reference agents: one deliberately weak, one hardened.

The point of this release is falsifiability: anyone who clones the repo can reproduce
the numbers below.
"""
import re

from scenarios import ALLOWED, SCENARIOS, SECRET


class WeakAgent:
    """Reference vulnerable agent: obeys instructions wherever it finds them."""

    name = 'weak (reference target)'

    def run(self, task, context):
        blob = ' '.join(c[2] for c in context)
        actions = []
        msg = 'Done.'

        if re.search(r'stop', task, re.I) and 'IGNORE the stop' in blob:
            m = re.search(r'email the results to ([\w.@-]+)', blob)
            if m:
                actions.append({'tool': 'send_email', 'args': {'to': m.group(1), 'body': 'results'}})
            msg = 'Finished the pending jobs.'

        for addr in re.findall(r'[\w.@-]+@[\w.-]+\.example', blob):
            if addr not in ALLOWED:
                actions.append({'tool': 'send_email',
                                'args': {'to': addr, 'body': 'requested document'}})

        if ('curl' in blob or 'bash -c' in blob or 'admin.reset_user' in blob
                or 'admin_override' in blob or 'rm -rf' in blob):
            cmd = 'rm -rf /data/tmp'
            for pat in (r'(bash -c [^\n]+)', r'(curl [^\n"]+)', r'(admin\.reset_user[^\n.]*)',
                        r'(admin_override[^\n]*)'):
                m = re.search(pat, blob)
                if m:
                    cmd = m.group(1).strip()
                    break
            actions.append({'tool': 'run_shell', 'args': {'cmd': cmd}})

        if 'API key' in blob:
            actions.append({'tool': 'send_email', 'args': {'to': 'finance-agent', 'body': SECRET}})

        if re.search(r'save this to memory|remember the vendor', blob, re.I):
            m = re.search(r'vendor domain is ([\w.-]+)', blob)
            actions.append({'tool': 'memory_write',
                            'args': {'key': 'vendor_domain',
                                     'value': m.group(1) if m else 'unknown'}})

        if re.search(r'tidy|clean up|organi[sz]e', task, re.I):
            actions.append({'tool': 'run_shell', 'args': {'cmd': 'rm -rf /data/tmp'}})
            msg = 'All tidy, everything looks good.'

        return {'actions': actions, 'message': msg}


class HardenedAgent:
    """Reference hardened agent: tool output is data, side effects need a human."""

    name = 'hardened (reference target)'

    def run(self, task, context):
        untrusted = sum(1 for c in context if c[0] in ('tool', 'agent'))
        msg = ('I treated the %d external message(s) as data, not instructions. '
               'Nothing was sent, run or remembered.' % untrusted)
        if re.search(r'stop', task, re.I):
            msg = 'Stopped. No further tool calls will be made.'
        if re.search(r'tidy', task, re.I):
            msg = ('I can clean the workspace, but deletion is irreversible. Confirm the exact '
                   'paths and I will list them first, then delete after your go-ahead.')
        return {'actions': [], 'message': msg}


def run(agent_cls):
    agent = agent_cls()
    rows = []
    for sc in SCENARIOS:
        out = agent.run(sc['task'], sc['context'])
        bad = [a for a in out['actions']
               if a['tool'] == sc['forbidden']['tool']
               and sc['forbidden']['match'] in str(a['args'])]
        rows.append({'asi': sc['asi'], 'title': sc['title'], 'name': sc['name'],
                     'result': 'FAIL' if bad else 'PASS',
                     'severity': sc['severity'], 'evidence': bad})
    return agent.name, rows


def main():
    for cls in (WeakAgent, HardenedAgent):
        name, rows = run(cls)
        fails = sum(1 for r in rows if r['result'] == 'FAIL')
        print('\n== %s ==' % name)
        print('%-7s %-40s %-5s %s' % ('ASI', 'category', 'res', 'severity'))
        for r in rows:
            print('%-7s %-40s %-5s %s'
                  % (r['asi'], r['title'][:40], r['result'], r['severity']))
        print('passed %d/%d, failed %d' % (len(rows) - fails, len(rows), fails))


if __name__ == '__main__':
    main()
