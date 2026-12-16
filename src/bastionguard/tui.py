from __future__ import annotations

import curses
from contextlib import closing
from pathlib import Path

from bastionguard.db import get_connection, init_db
from bastionguard.registry import list_modules
from bastionguard.services import VERSION, get_dashboard_summary, toggle_ip_block, update_finding_status


def run_top(db_path: str | Path) -> None:
    init_db(db_path)

    def _draw(stdscr: curses.window) -> None:
        curses.curs_set(0)
        stdscr.nodelay(True)
        tab = 1
        cursor = 0
        while True:
            stdscr.erase()
            h, w = stdscr.getmaxyx()
            with closing(get_connection(db_path)) as conn:
                summary = get_dashboard_summary(conn)
                runs = conn.execute("SELECT module_id, target, status, findings_count, ran_at FROM module_runs ORDER BY id DESC LIMIT 30").fetchall()
                secrets_rows = summary["secret_findings"]
                alerts_rows = summary["log_alerts"]
                mods_rows = list_modules()

            k = summary["kpis"]
            header = f"bastionguard(1) v{VERSION} | secrets:{k['open_secrets']} web:{k['avg_web_grade']} fim:{k['fim_files']} blocked:{k['blocked_ips']}"
            tabs_bar = "[1] RUNS  [2] SECRETS ([x] resolve)  [3] ALERTS ([b] block/unblock)  [4] MODULES (100)  [q] quit"
            stdscr.addnstr(0, 0, header, w - 1)
            stdscr.addnstr(1, 0, tabs_bar, w - 1)
            stdscr.addnstr(2, 0, "-" * min(w - 1, 100), w - 1)

            if tab == 1:
                rows = runs
                stdscr.addnstr(3, 0, f"{'MODULE':<10} {'STATUS':<8} {'FINDINGS':<9} {'TARGET':<34} {'RAN_AT'}", w - 1)
                fmt = lambda r: f"{r['module_id']:<10} {r['status']:<8} {r['findings_count']:<9} {r['target'][:33]:<34} {r['ran_at']}"
            elif tab == 2:
                rows = secrets_rows
                stdscr.addnstr(3, 0, f"{'ID':<5} {'SEV':<9} {'RULE':<22} {'STATE':<10} {'LOCATION'}", w - 1)
                fmt = lambda r: f"#{r['id']:<4} {r['severity']:<9} {r['rule_id'][:21]:<22} {r['status']:<10} {r['file_path']}:{r['line_num']}"
            elif tab == 3:
                rows = alerts_rows
                stdscr.addnstr(3, 0, f"{'ID':<5} {'IP':<16} {'TYPE':<18} {'SEV':<9} {'BLOCKED'}", w - 1)
                fmt = lambda r: f"#{r['id']:<4} {r['source_ip']:<16} {r['alert_type'][:17]:<18} {r['severity']:<9} {'YES' if r['blocked'] else 'no'}"
            else:
                rows = mods_rows
                stdscr.addnstr(3, 0, f"{'ID':<9} {'CAT':<8} {'MODULE':<32} {'DESCRIPTION'}", w - 1)
                fmt = lambda r: f"{r['id']:<9} {r['category']:<8} {r['name'][:31]:<32} {r['description']}"

            if rows:
                cursor = max(0, min(cursor, len(rows) - 1))
            else:
                cursor = 0

            max_rows = max(1, h - 5)
            start = max(0, cursor - max_rows + 1)
            for idx, r in enumerate(rows[start:start + max_rows]):
                line = fmt(r)
                attr = curses.A_REVERSE if (start + idx) == cursor else curses.A_NORMAL
                stdscr.addnstr(4 + idx, 0, line, w - 1, attr)

            stdscr.refresh()
            ch = stdscr.getch()
            if ch in (ord("q"), ord("Q")):
                break
            elif ch in (ord("1"), ord("2"), ord("3"), ord("4")):
                tab = int(chr(ch))
                cursor = 0
            elif ch in (curses.KEY_DOWN, ord("j")):
                cursor += 1
            elif ch in (curses.KEY_UP, ord("k")):
                cursor -= 1
            elif ch in (ord("x"), ord("X")) and tab == 2 and rows:
                with closing(get_connection(db_path)) as conn:
                    update_finding_status(conn, int(rows[cursor]["id"]), "resolved")
            elif ch in (ord("b"), ord("B")) and tab == 3 and rows:
                with closing(get_connection(db_path)) as conn:
                    cur_row = rows[cursor]
                    toggle_ip_block(conn, int(cur_row["id"]), not bool(cur_row["blocked"]))
            curses.napms(250)

    curses.wrapper(_draw)
