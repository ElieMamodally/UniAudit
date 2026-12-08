"""CLI du moteur : valider la bibliothèque, lister les contrôles, auditer une cible.

Exemples :
  uniaudit-engine validate --library library
  uniaudit-engine list --library library --profile ecommerce
  uniaudit-engine audit --library library --profile pme --web https://site.exemple --authorized
  uniaudit-engine audit --library library --profile pme --linux srv.exemple \
      --ssh-user audit --ssh-key ~/.ssh/audit_ed25519 --params cible.yaml --authorized
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import yaml

from .connector import ExecutionOptions, Target
from .library import Library, LibraryError, load_library
from .result import STATUS_LABELS_FR, Status
from .runner import run_target
from .scoring import ScoreItem, asset_score, band


def _library(args) -> Library:
    try:
        return load_library(args.library)
    except LibraryError as exc:
        print(exc, file=sys.stderr)
        sys.exit(2)


def cmd_validate(args) -> int:
    lib = _library(args)
    mvp = sum(1 for c in lib.controls.values() if c.mvp)
    print(f"Bibliothèque valide : {len(lib.controls)} contrôles ({mvp} MVP), {len(lib.profiles)} profils, "
          f"{len(lib.frameworks)} référentiels, {len(lib.rules)} règles de corrélation")
    for w in lib.warnings:
        print(f"  avertissement : {w}")
    return 0


def cmd_list(args) -> int:
    lib = _library(args)
    controls = lib.profile_controls(args.profile) if args.profile else list(lib.controls.values())
    for c in sorted(controls, key=lambda c: c.id):
        print(f"{c.id:8} {'MVP' if c.mvp else '   '} {c.target:5} {c.access_level:13} "
              f"crit.{c.severity} poids {lib.weight(c.id, args.profile)}  {c.title}")
    return 0


def cmd_audit(args) -> int:
    if not args.authorized:
        print("Refus : confirmez avec --authorized que vous êtes propriétaire de la cible ou dûment autorisé.",
              file=sys.stderr)
        return 3
    lib = _library(args)
    params = yaml.safe_load(Path(args.params).read_text(encoding="utf-8")) if args.params else {}
    access = params.pop("access", {}) if isinstance(params, dict) else {}
    if args.web:
        target = Target("web", args.web, access=access, params=params)
    else:
        ssh = {"username": args.ssh_user, "port": args.ssh_port}
        if args.ssh_key:
            ssh["private_key"] = Path(args.ssh_key).expanduser().read_text(encoding="utf-8")
        if os.environ.get("UNIAUDIT_SSH_PASSWORD"):
            ssh["password"] = os.environ["UNIAUDIT_SSH_PASSWORD"]
        access.setdefault("ssh_readonly", ssh)
        target = Target("linux", args.linux, access=access, params=params)
    controls = lib.profile_controls(args.profile) if args.profile else list(lib.controls.values())
    if args.mvp_only:
        controls = [c for c in controls if c.mvp]
    options = ExecutionOptions(allowed_cidrs=tuple(args.allow_cidr or ()), request_delay_s=args.delay)

    def progress(i, n, r):
        if not args.quiet:
            print(f"[{i:2}/{n}] {r.control_id:8} {STATUS_LABELS_FR[r.status]:15} {r.message or ''}"[:160])

    results = run_target(target, controls, lib, args.profile, options=options, on_progress=progress)
    score = asset_score(ScoreItem(r.status, r.weight) for r in results)
    thresholds = lib.profiles[args.profile].thresholds if args.profile else None
    summary = {s.value: sum(1 for r in results if r.status == s) for s in Status}
    print(f"\nScore : {score.value if score.value is not None else 'indisponible'} "
          f"({band(score.value, thresholds)}) — couverture {score.verified}/{score.applicable} — {summary}")
    if args.json:
        Path(args.json).write_text(json.dumps({"score": score.as_dict(), "results": [r.to_dict() for r in results]},
                                              ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"Résultats écrits dans {args.json}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="uniaudit-engine", description="Moteur d'audit UniAudit (lecture seule)")
    p.add_argument("--library", default=os.environ.get("UNIAUDIT_LIBRARY", "library"))
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate", help="valider la bibliothèque YAML").set_defaults(fn=cmd_validate)
    lp = sub.add_parser("list", help="lister les contrôles")
    lp.add_argument("--profile")
    lp.set_defaults(fn=cmd_list)
    ap = sub.add_parser("audit", help="auditer une cible autorisée")
    tgt = ap.add_mutually_exclusive_group(required=True)
    tgt.add_argument("--web", help="URL du site")
    tgt.add_argument("--linux", help="hôte du serveur Linux")
    ap.add_argument("--profile")
    ap.add_argument("--mvp-only", action="store_true")
    ap.add_argument("--ssh-user", default="uniaudit")
    ap.add_argument("--ssh-port", type=int, default=22)
    ap.add_argument("--ssh-key")
    ap.add_argument("--params", help="YAML des paramètres de cible (et accès éventuels)")
    ap.add_argument("--allow-cidr", action="append", help="réseau autorisé (laboratoire uniquement)")
    ap.add_argument("--delay", type=float, default=0.2)
    ap.add_argument("--json")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--authorized", action="store_true", help="je confirme être autorisé à auditer la cible")
    ap.set_defaults(fn=cmd_audit)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
