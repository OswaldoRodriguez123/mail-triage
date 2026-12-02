import argparse
import getpass
import json
import re
import secrets
import sys
from pathlib import Path
from types import SimpleNamespace

from mail_triage.auth import Auth, AuthError
from mail_triage.classifier import ClefClient
from mail_triage.config import load_config
from mail_triage.graph import GraphClient, GraphError
from mail_triage.http import UrllibHttp
from mail_triage.keychain import (
    CLOUDFLARE_ACCOUNT_ID,
    CLOUDFLARE_TOKEN,
    PLAN_HMAC_KEY,
    REFRESH_TOKEN,
    MacKeychain,
)
from mail_triage.pipeline import rescue_allowed, scan, scan_inbox
from mail_triage.providers.base import ProviderError
from mail_triage.providers.factory import get_provider
from mail_triage.purge import feedback, parse_selection, purge, undo
from mail_triage.rdap import domain_age_days
from mail_triage.report import load, render
from mail_triage.rules import RuleSet
from mail_triage.store import Store

SETUP_STEPS = """Falta `client_id` en tu configuración.

1. Registra una app en https://portal.azure.com (cuentas personales).
2. Permisos delegados: Mail.ReadWrite y offline_access.
3. Activa "Allow public client flows".
4. Copia el Application (client) ID en ~/.config/mail-triage/config.toml:
   client_id = "tu-client-id"
"""

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _plan_secret(keychain) -> bytes:
    """Key used to HMAC the plan digest and the confirmation code.

    Generated once and kept in the Keychain; reports on disk stay
    unforgeable without it. Fails closed if the Keychain is unusable.
    """
    try:
        raw = keychain.get(PLAN_HMAC_KEY)
        if raw:
            try:
                return bytes.fromhex(raw)
            except ValueError:
                pass  # corrupted entry: rotate below
        key = secrets.token_bytes(32)
        keychain.set(PLAN_HMAC_KEY, key.hex())
        return key
    except RuntimeError as exc:
        raise AuthError(f"no se pudo acceder a la clave HMAC en el Keychain: {exc}") from exc


def _status() -> int:
    cfg = load_config()
    keychain = MacKeychain()
    print(json.dumps({
        "config_dir": str(cfg.config_dir),
        "state_dir": str(cfg.state_dir),
        "client_id_present": cfg.client_id is not None,
        "max_per_run": cfg.max_per_run,
        "inbox_lookback_days": cfg.inbox_lookback_days,
        "inbox_audit_days": cfg.inbox_audit_days,
        "credentials": {
            "graph": keychain.get(REFRESH_TOKEN) is not None,
            "cloudflare": keychain.get(CLOUDFLARE_TOKEN) is not None,
        },
    }, ensure_ascii=False, indent=2))
    return 0


def build_context(args) -> SimpleNamespace:
    cfg = load_config()
    if not cfg.client_id:
        raise AuthError(SETUP_STEPS)
    state_dir = Path(cfg.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    import contextlib
    with contextlib.suppress(OSError):
        state_dir.chmod(0o700)
    keychain = MacKeychain()
    http = UrllibHttp()
    auth = Auth(http, keychain, cfg.client_id)
    store = Store(state_dir / "state.db")
    store.init()
    account_id = keychain.get(CLOUDFLARE_ACCOUNT_ID)
    token = keychain.get(CLOUDFLARE_TOKEN)
    clef = ClefClient(http, account_id, token) if account_id and token else None
    provider_name = getattr(args, "provider", None) or "outlook"
    graph_client = GraphClient(http, auth.access_token)
    provider = get_provider(provider_name, graph_client)
    return SimpleNamespace(
        cfg=cfg,
        auth=auth,
        graph=graph_client,
        provider=provider,
        store=store,
        ruleset=RuleSet.load(Path(__file__).resolve().parent / "rules" / "data"),
        clef=clef,
        rdap=SimpleNamespace(domain_age_days=domain_age_days),
        plan_secret=_plan_secret(keychain),
    )


def _login(args) -> int:
    if args.cloudflare:
        account_id = input("Cloudflare account ID: ").strip()
        token = getpass.getpass("API token de Workers AI: ").strip()
        if not account_id or not token:
            print("Faltan datos; no se guardó nada.", file=sys.stderr)
            return 2
        keychain = MacKeychain()
        keychain.set(CLOUDFLARE_ACCOUNT_ID, account_id)
        keychain.set(CLOUDFLARE_TOKEN, token)
        print("Credenciales de Cloudflare guardadas en el Keychain.")
        return 0

    cfg = load_config()
    if not cfg.client_id:
        print(SETUP_STEPS, file=sys.stderr)
        return 2
    auth = Auth(UrllibHttp(), MacKeychain(), cfg.client_id)
    code = auth.start_login()
    print(f"Abre {code.verification_uri} e ingresa el código {code.user_code}.")
    auth.wait_for_login(code)
    print("Sesión guardada en el Keychain.")
    return 0


def _load_report(context, run_id: str):
    if not run_id or not _RUN_ID_RE.match(run_id):
        print("run_id inválido.", file=sys.stderr)
        return None
    try:
        return load(
            run_id,
            Path(context.cfg.state_dir) / "runs",
            secret=getattr(context, "plan_secret", None),
        )
    except FileNotFoundError:
        print(f"No existe la corrida {run_id}.", file=sys.stderr)
        return None
    except ValueError as exc:
        print(f"No se pudo abrir la corrida {run_id}: {exc}", file=sys.stderr)
        return None


def _scan(args) -> int:
    context = build_context(args)
    if not args.inbox:
        rescued = rescue_allowed(context.provider, context.store)
        if rescued:
            print(f"Rescatados automáticamente a Bandeja: {len(rescued)}.")
    max_items = None if args.all else (args.max if args.max is not None else context.cfg.max_per_run)
    if args.inbox:
        report, code = scan_inbox(
            context.cfg,
            context.provider,
            context.store,
            context.ruleset,
            context.clef,
            max_items=max_items,
            secret=getattr(context, "plan_secret", None),
        )
    else:
        report, code = scan(
            context.cfg,
            context.provider,
            context.store,
            context.ruleset,
            context.clef,
            context.rdap,
            include_reviewed=args.include_reviewed,
            max_items=max_items,
            secret=getattr(context, "plan_secret", None),
        )
    print(render(report))
    print(f"\nCódigo {code} (válido 60 min)")
    return 0


def _purge(args) -> int:
    if not args.run:
        print("Falta --run.", file=sys.stderr)
        return 2
    if not args.code:
        print("Falta --code (el código de 6 caracteres del reporte).", file=sys.stderr)
        return 2
    if not args.delete and not args.rescue and not args.group:
        print("Falta una selección: --delete, --rescue o --group.", file=sys.stderr)
        return 2

    context = build_context(args)
    report = _load_report(context, args.run)
    if report is None:
        return 2
    if not report.code_matches(args.code):
        print("Código inválido o expirado; no se movió nada.", file=sys.stderr)
        return 2
    try:
        selection = parse_selection(args.delete, args.rescue, args.group, report=report)
    except ValueError as exc:
        print(f"Selección inválida: {exc}", file=sys.stderr)
        return 2

    try:
        result = purge(context.cfg, context.provider, context.store, report, args.code, selection)
    except ValueError as exc:
        print(f"Selección inválida: {exc}", file=sys.stderr)
        return 2
    if not result.moved and not result.failed and not result.aborted:
        print("Código inválido o expirado; no se movió nada.", file=sys.stderr)
        return 2
    print(f"Movidos: {len(result.moved)}. Fallidos: {len(result.failed)}.")
    for number, status in result.failed:
        print(f"  {number}: Graph {status}")
    if result.aborted:
        print("Se detuvo tras 3 fallos consecutivos; el resto no se tocó.", file=sys.stderr)
        return 1
    return 0


def _undo(args) -> int:
    if not args.run:
        print("Falta --run.", file=sys.stderr)
        return 2
    context = build_context(args)
    report = _load_report(context, args.run)
    if report is None:
        return 2
    result = undo(context.cfg, context.provider, context.store, report, message_n=args.message)
    destination = "la Bandeja" if report.mode.startswith("inbox") else "No deseados"
    print(f"Movidos de vuelta a {destination}: {len(result.moved)}. Fallidos: {len(result.failed)}.")
    for number, status in result.failed:
        print(f"  {number}: Graph {status}")
    return 0 if not result.failed else 1


def _feedback(args) -> int:
    verdict = "allow" if args.keep else "block" if args.spam else None
    if verdict is None:
        print("Indica --keep o --spam.", file=sys.stderr)
        return 2
    context = build_context(args)
    report = _load_report(context, args.run)
    if report is None:
        return 2
    try:
        message = feedback(
            context.cfg,
            context.provider,
            context.store,
            report,
            args.n,
            verdict,
            rescue=args.rescue,
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(message)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mail-triage")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="muestra la configuración y el estado")

    login = sub.add_parser("login", help="autoriza Microsoft Graph o Cloudflare")
    login.add_argument("--cloudflare", action="store_true", help="guarda credenciales de Cloudflare")

    scan_parser = sub.add_parser("scan", help="revisa No deseados sin mover nada")
    scan_parser.add_argument("--provider", default="outlook", help="proveedor (por defecto outlook)")
    scan_parser.add_argument("--max", type=int, default=None, help="máximo de mensajes")
    scan_parser.add_argument("--all", action="store_true", help="ignora el tope")
    scan_parser.add_argument("--include-reviewed", action="store_true",
                             help="vuelve a mostrar los ya marcados como revisar")
    scan_parser.add_argument("--inbox", action="store_true",
                             help="audita la Bandeja en vez de No deseados")

    purge_parser = sub.add_parser("purge", help="mueve lo aprobado a Papelera (No deseados) o No deseados (Bandeja)")
    purge_parser.add_argument("--provider", default="outlook", help="proveedor (por defecto outlook)")
    purge_parser.add_argument("--run", help="run_id del reporte")
    purge_parser.add_argument("--code", help="código de confirmación")
    purge_parser.add_argument("--delete", help="números a borrar, ej. 1,4,7 o 1-3")
    purge_parser.add_argument("--rescue", help="números a rescatar")
    purge_parser.add_argument("--group", action="append",
                              help="grupo completo: delete o rescue")

    undo_parser = sub.add_parser("undo", help="devuelve mensajes a No deseados")
    undo_parser.add_argument("--provider", default="outlook", help="proveedor (por defecto outlook)")
    undo_parser.add_argument("--run", help="run_id del reporte")
    undo_parser.add_argument("--message", type=int, help="solo un número")

    feedback_parser = sub.add_parser("feedback", help="corrige la clasificación de un mensaje")
    feedback_parser.add_argument("--provider", default="outlook", help="proveedor (por defecto outlook)")
    feedback_parser.add_argument("run")
    feedback_parser.add_argument("n", type=int)
    verdict = feedback_parser.add_mutually_exclusive_group()
    verdict.add_argument("--keep", action="store_true", help="es legítimo")
    verdict.add_argument("--spam", action="store_true", help="es fraude")
    feedback_parser.add_argument("--rescue", action="store_true",
                                 help="devuélvelo a la Bandeja ahora")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "status":
            return _status()
        if args.command == "login":
            return _login(args)
        if args.command == "scan":
            return _scan(args)
        if args.command == "purge":
            return _purge(args)
        if args.command == "undo":
            return _undo(args)
        if args.command == "feedback":
            return _feedback(args)
    except (AuthError, GraphError, ProviderError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
