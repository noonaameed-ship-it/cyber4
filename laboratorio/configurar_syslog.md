# Reenvío de syslog a Cyber4 (por fabricante)

Reemplaza `<IP>` por la IP de tu Mac donde corre Cyber4 (`ipconfig getifaddr en0`)
y usa el puerto **5514 UDP**. No necesitas crear usuarios para syslog.

## FortiGate (FortiOS)
```
config log syslogd setting
    set status enable
    set server <IP>
    set port 5514
    set mode udp
    set format default
end
# asegúrate de registrar eventos VPN:
config log eventfilter
    set vpn enable
end
```

## Mikrotik (RouterOS)
```
/system logging action add name=cyber4 target=remote remote=<IP> remote-port=5514
/system logging add topics=ipsec action=cyber4
/system logging add topics=system,error action=cyber4
```

## Aruba CX
```
configure terminal
logging <IP> udp 5514
logging severity debug
```

## VMware ESXi
```
esxcli system syslog config set --loghost='udp://<IP>:5514'
esxcli system syslog reload
# abre el puerto de salida si el firewall de ESXi lo pide:
esxcli network firewall ruleset set --ruleset-id=syslog --enabled=true
```

## Cisco ASA / IOS
```
logging host <IP> udp/5514
logging trap informational
logging on
```

## Verificar
1. En Cyber4: **VPN / IPsec → Syslog (push) → Iniciar receptor**.
2. Genera un evento (p. ej. un login fallido) o corre `atacar.sh`.
3. El contador "recibidas" debe subir y aparecer los incidentes.
