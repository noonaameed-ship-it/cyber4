# -*- coding: utf-8 -*-
"""
Cyber4 · conector Mikrotik (RouterOS) por SSH
=============================================
Se conecta a un router Mikrotik con las credenciales que da el usuario y trae
sus logs de IPsec (y los peers activos como contexto). No guarda credenciales:
quien llama decide si las conserva (ver ipsec_web.py, archivo gitignored).

Requisitos en el Mikrotik:
  • SSH habilitado:            /ip service enable ssh
  • Un usuario con permiso de lectura (grupo 'read' basta).
  • Que la laptop donde corre Cyber4 alcance la IP del router.

Uso directo (prueba):
  python3 mikrotik.py 192.168.88.1 admin 'MI_PASS' --puerto 22

Dependencia: paramiko  (pip install paramiko)
"""
import re
import socket


class ErrorMikrotik(Exception):
    """Error legible para mostrar en la interfaz (sin filtrar secretos)."""


def _cliente_ssh():
    try:
        import paramiko
    except ImportError:
        raise ErrorMikrotik(
            "Falta la librería 'paramiko'. Instálala con:  pip3 install paramiko")
    return paramiko


def _ejecutar(host, usuario, password, puerto, comandos, timeout=12):
    """Abre una sesión SSH, corre los comandos y devuelve {cmd: salida}."""
    paramiko = _cliente_ssh()
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        cli.connect(hostname=host, port=int(puerto), username=usuario,
                    password=password, timeout=timeout, allow_agent=False,
                    look_for_keys=False)
    except paramiko.AuthenticationException:
        raise ErrorMikrotik("Usuario o contraseña incorrectos.")
    except (socket.timeout, socket.error, OSError) as e:
        raise ErrorMikrotik(
            f"No se pudo conectar a {host}:{puerto}. "
            f"¿Está encendido, con SSH activo y alcanzable desde esta red? ({e})")
    except Exception as e:                                   # noqa: BLE001
        raise ErrorMikrotik(f"Fallo de conexión SSH: {e}")

    salidas = {}
    try:
        for c in comandos:
            _in, out, err = cli.exec_command(c, timeout=timeout)
            salidas[c] = out.read().decode("utf-8", "ignore")
    finally:
        cli.close()
    return salidas


# RouterOS corta las líneas largas de /log print con continuaciones; las unimos.
def _normalizar_log(texto):
    lineas, buffer = [], ""
    for raw in texto.splitlines():
        if not raw.strip():
            continue
        # una línea nueva de log empieza con un tiempo (mes/día o fecha o hh:mm:ss)
        if re.match(r"^\s*(\d+\s+)?([a-z]{3}/\d{1,2}|\d{4}-\d{2}-\d{2}|\d{2}:\d{2}:\d{2})",
                    raw, re.I):
            if buffer:
                lineas.append(buffer.strip())
            buffer = raw
        else:
            buffer += " " + raw.strip()
    if buffer:
        lineas.append(buffer.strip())
    return lineas


def traer_logs_ipsec(host, usuario, password, puerto=22, limite=1000):
    """Devuelve (lineas_log, contexto). Lanza ErrorMikrotik si algo falla."""
    cmds = [
        f'/log print without-paging where topics~"ipsec"',
        '/ip ipsec active-peers print terse',
        '/system identity print',
    ]
    salidas = _ejecutar(host, usuario, password, puerto, cmds)

    lineas = _normalizar_log(salidas.get(cmds[0], ""))
    if limite:
        lineas = lineas[-limite:]

    # contexto (no crítico si falla)
    peers = [l.strip() for l in salidas.get(cmds[1], "").splitlines() if l.strip()]
    ident = ""
    mi = re.search(r"name:\s*(\S+)", salidas.get(cmds[2], ""))
    if mi:
        ident = mi.group(1)

    contexto = {"identidad": ident, "peers_activos": peers, "total_log": len(lineas)}
    return lineas, contexto


def analizar_router(host, usuario, password, puerto=22, limite=1000):
    """Conecta, trae los logs y los pasa por el motor IPsec. Todo en uno."""
    import motor_ipsec
    lineas, contexto = traer_logs_ipsec(host, usuario, password, puerto, limite)
    servidor = contexto.get("identidad") or host
    eventos, stats, incidentes = motor_ipsec.analizar(lineas, servidor=servidor)
    return {"contexto": contexto, "stats": stats, "eventos": eventos,
            "incidentes": incidentes, "lineas": lineas}


if __name__ == "__main__":
    import sys, argparse
    p = argparse.ArgumentParser(description="Trae y analiza logs IPsec de un Mikrotik")
    p.add_argument("host")
    p.add_argument("usuario")
    p.add_argument("password")
    p.add_argument("--puerto", default=22, type=int)
    a = p.parse_args()
    try:
        r = analizar_router(a.host, a.usuario, a.password, a.puerto)
    except ErrorMikrotik as e:
        print("ERROR:", e); sys.exit(1)
    s = r["stats"]
    print(f"Router: {r['contexto']['identidad']} · peers activos: "
          f"{len(r['contexto']['peers_activos'])}")
    print(f"Eventos IPsec: {s['procesados']} · ataques: {s['eventos_ataque']} · "
          f"incidentes: {s['incidentes']} ({s['criticos']} críticos)")
    for i in r["incidentes"]:
        print(f"  [{i['severidad']:8}] {i['ip']:16} {i['eventos']:3} ev · {i['mitre']}")
