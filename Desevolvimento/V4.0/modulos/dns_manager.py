#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DNS Manager - RRFS Proteção OS

O usuário pode escolher:
  1) um DNS pronto (Cloudflare, Google, Quad9...), ou
  2) qualquer IP + PORTA (ex.: 192.168.0.2:53, ou 127.0.0.1:5353 para
     um app de DNS local como dnscrypt-proxy, Pi-hole, AdGuard Home,
     Unbound, Stubby...).

COMO FUNCIONA A PORTA
  O /etc/resolv.conf NÃO aceita porta (só "nameserver IP", sempre 53).
  Por isso:
    - todos os servidores na porta 53  -> modo DIRETO: grava o
      resolv.conf com os IPs.
    - algum servidor em outra porta    -> modo ENCAMINHADOR: um serviço
      do RRFS (rrfs-dns, usa o programa dnsmasq) local (127.0.2.53:53) recebe as consultas do sistema e as repassa
      para IP#PORTA. O resolv.conf aponta para 127.0.2.53.

SEGURANÇA / NÃO FICAR SEM INTERNET
  - Antes de aplicar, o IP:porta é TESTADO com uma consulta DNS real.
    Se o servidor principal não responder, nada é alterado.
  - Depois de aplicar, testa de novo; se falhar, volta ao resolv.conf
    anterior automaticamente.
  - "Proteger" = chattr +i no resolv.conf + NetworkManager impedido de
    sobrescrevê-lo.
  - O dnsmasq escuta SOMENTE em 127.0.2.53 (nunca na rede).
"""

import os
import json
import time
import socket
import struct
import random
import shutil
import logging
import ipaddress
import threading
from datetime import datetime

from modulos.utils import (
    executar_comando,
    salvar_json,
    escrever_arquivo,
    ler_arquivo,
)

logger = logging.getLogger('RRFS.DNS')

PRESETS = {
    'cloudflare': {
        'nome': 'Cloudflare', 'primario': '1.1.1.1',
        'secundario': '1.0.0.1',
        'descricao': 'Rápido e focado em privacidade',
    },
    'cloudflare_seguro': {
        'nome': 'Cloudflare Segurança', 'primario': '1.1.1.2',
        'secundario': '1.0.0.2',
        'descricao': 'Bloqueia sites de malware',
    },
    'google': {
        'nome': 'Google', 'primario': '8.8.8.8',
        'secundario': '8.8.4.4',
        'descricao': 'Estável e amplamente disponível',
    },
    'quad9': {
        'nome': 'Quad9', 'primario': '9.9.9.9',
        'secundario': '149.112.112.112',
        'descricao': 'Bloqueia domínios maliciosos',
    },
    'adguard': {
        'nome': 'AdGuard', 'primario': '94.140.14.14',
        'secundario': '94.140.15.15',
        'descricao': 'Bloqueia anúncios e rastreadores',
    },
    'opendns': {
        'nome': 'OpenDNS', 'primario': '208.67.222.222',
        'secundario': '208.67.220.220',
        'descricao': 'Filtro de segurança da Cisco',
    },
    'personalizado': {
        'nome': 'Personalizado', 'primario': '', 'secundario': '',
        'descricao': 'IP e porta da sua escolha',
    },
}


class DNSManager:

    RESOLV        = '/etc/resolv.conf'
    NM_CONF       = '/etc/NetworkManager/conf.d/99-rrfs-dns.conf'
    FWD_DIR       = '/etc/rrfs'
    FWD_CONF      = '/etc/rrfs/dns-forwarder.conf'
    FWD_UNIT      = '/etc/systemd/system/rrfs-dns.service'
    FWD_SERVICO   = 'rrfs-dns'
    LEGADO_CONF   = '/etc/dnsmasq.d/rrfs-dns.conf'   # versão anterior
    IP_ENCAMINHADOR = '127.0.2.53'

    def __init__(self, base_dir: str):
        self.base_dir  = base_dir
        self._cfg_path = os.path.join(base_dir, 'dados', 'dns_config.json')
        self._lock     = threading.Lock()
        self._config   = self._carregar()

    # ── Config ────────────────────────────────────────────

    def _carregar(self) -> dict:
        cfg = {
            'dns_primario': '1.1.1.1', 'porta_primaria': 53,
            'dns_secundario': '1.0.0.1', 'porta_secundaria': 53,
            'dns_nome': 'Cloudflare', 'preset': 'cloudflare',
            'proteger': True, 'configurado': False,
            'modo': 'direto',
        }
        try:
            if os.path.exists(self._cfg_path):
                with open(self._cfg_path, 'r') as f:
                    cfg.update(json.load(f))
        except Exception as e:
            logger.error(f"dns carregar: {e}")
        return cfg

    def _salvar(self):
        salvar_json(self._cfg_path, self._config)

    # ── Validação ─────────────────────────────────────────

    @staticmethod
    def _validar_ip(txt):
        """Retorna o IP normalizado ou None."""
        try:
            t = str(txt or '').strip().strip('[]')
            return str(ipaddress.ip_address(t))
        except Exception:
            return None

    @staticmethod
    def _validar_porta(v, padrao=53):
        if v is None or str(v).strip() == '':
            return padrao
        try:
            p = int(str(v).strip())
            return p if 1 <= p <= 65535 else None
        except Exception:
            return None

    def _resolver_servidores(self, preset, dns1, dns2, porta1, porta2):
        """Retorna (nome, [(ip, porta), ...], erro)."""
        preset = preset if preset in PRESETS else 'personalizado'
        if preset != 'personalizado':
            p = PRESETS[preset]
            return p['nome'], [(p['primario'], 53), (p['secundario'], 53)], None

        ip1 = self._validar_ip(dns1)
        if not ip1:
            return None, None, f'IP do DNS primário inválido: "{dns1}"'
        pt1 = self._validar_porta(porta1)
        if pt1 is None:
            return None, None, 'Porta do DNS primário inválida (1 a 65535)'
        servidores = [(ip1, pt1)]
        if str(dns2 or '').strip():
            ip2 = self._validar_ip(dns2)
            if not ip2:
                return None, None, f'IP do DNS secundário inválido: "{dns2}"'
            pt2 = self._validar_porta(porta2)
            if pt2 is None:
                return None, None, 'Porta do DNS secundário inválida (1 a 65535)'
            servidores.append((ip2, pt2))
        nome = f'Personalizado ({self._fmt(ip1, pt1)})'
        return nome, servidores, None

    @staticmethod
    def _fmt(ip, porta):
        base = f'[{ip}]' if ':' in ip else ip
        return base if porta == 53 else f'{base}:{porta}'

    # ════════════════════════════════════════════════════
    # TESTE DE UM SERVIDOR DNS (IP + PORTA)
    # ════════════════════════════════════════════════════

    @staticmethod
    def _consulta(ip: str, porta: int, nome: str = 'debian.org',
                  timeout: float = 3.0) -> float:
        """
        Faz uma consulta DNS real (tipo A) em ip:porta.
        UDP primeiro; se falhar, TCP. Retorna a latência em ms
        ou levanta exceção.
        """
        qid = random.randint(0, 65535)
        header = struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 0)
        qname = b''.join(
            bytes([len(p)]) + p.encode() for p in nome.split('.')
        ) + b'\x00'
        pkt = header + qname + struct.pack('>HH', 1, 1)
        fam = socket.AF_INET6 if ':' in ip else socket.AF_INET

        t0 = time.time()
        dados = None
        try:
            s = socket.socket(fam, socket.SOCK_DGRAM)
            s.settimeout(timeout)
            s.sendto(pkt, (ip, porta))
            dados, _ = s.recvfrom(4096)
            s.close()
        except Exception:
            try:
                s = socket.socket(fam, socket.SOCK_STREAM)
                s.settimeout(timeout)
                s.connect((ip, porta))
                s.sendall(struct.pack('>H', len(pkt)) + pkt)
                tam = s.recv(2)
                if len(tam) < 2:
                    raise OSError('resposta TCP vazia')
                n = struct.unpack('>H', tam)[0]
                dados = b''
                while len(dados) < n:
                    parte = s.recv(n - len(dados))
                    if not parte:
                        break
                    dados += parte
                s.close()
            except Exception as e:
                raise OSError(f'sem resposta ({e})')

        if not dados or len(dados) < 12:
            raise OSError('resposta inválida')
        rid, flags = struct.unpack('>HH', dados[:4])
        if rid != qid:
            raise OSError('resposta não corresponde à consulta')
        if flags & 0x000F != 0:
            raise OSError(f'servidor respondeu com erro (RCODE {flags & 0xF})')
        return (time.time() - t0) * 1000

    def testar(self, ip: str, porta=53) -> dict:
        """API: testa se um IP:porta responde como servidor DNS."""
        ip_n = self._validar_ip(ip)
        pt = self._validar_porta(porta)
        if not ip_n:
            return {'sucesso': False, 'erro': 'IP inválido'}
        if pt is None:
            return {'sucesso': False, 'erro': 'Porta inválida (1 a 65535)'}
        try:
            ms = self._consulta(ip_n, pt)
            return {
                'sucesso': True, 'ms': round(ms, 1),
                'mensagem': f'{self._fmt(ip_n, pt)} respondeu em {ms:.0f} ms',
            }
        except Exception as e:
            return {
                'sucesso': False,
                'erro': f'{self._fmt(ip_n, pt)} não respondeu: {e}',
            }

    # ════════════════════════════════════════════════════
    # ARQUIVOS DO SISTEMA
    # ════════════════════════════════════════════════════

    def _nameservers_resolv(self) -> list:
        ns = []
        for l in ler_arquivo(self.RESOLV, '').splitlines():
            p = l.split()
            if len(p) >= 2 and p[0] == 'nameserver':
                ns.append(p[1])
        return ns

    def _resolv_travado(self) -> bool:
        r = executar_comando(['lsattr', '-d', self.RESOLV], timeout=5)
        if not r['sucesso'] or not r['saida']:
            return False
        return 'i' in r['saida'].split()[0]

    def _escrever_resolv(self, nameservers: list) -> bool:
        conteudo = (
            '# Gerado pelo RRFS Proteção OS - nao edite\n'
            + ''.join(f'nameserver {n}\n' for n in nameservers[:3])
            + 'options timeout:2 attempts:2\n'
        )
        executar_comando(['chattr', '-i', self.RESOLV], timeout=5)
        try:
            if os.path.islink(self.RESOLV):
                os.remove(self.RESOLV)   # era link do systemd-resolved
        except Exception:
            pass
        return escrever_arquivo(self.RESOLV, conteudo, 0o644)

    def _restaurar_resolv_texto(self, texto: str):
        executar_comando(['chattr', '-i', self.RESOLV], timeout=5)
        try:
            if os.path.islink(self.RESOLV):
                os.remove(self.RESOLV)
        except Exception:
            pass
        escrever_arquivo(self.RESOLV, texto, 0o644)

    def _nm_bloquear(self, ativar: bool):
        """Impede o NetworkManager de sobrescrever o resolv.conf."""
        try:
            if ativar:
                if os.path.isdir(os.path.dirname(self.NM_CONF)):
                    conteudo = (
                        '# RRFS Proteção OS\n[main]\n'
                        'dns=none\nrc-manager=unmanaged\n'
                    )
                    if ler_arquivo(self.NM_CONF) != conteudo:
                        escrever_arquivo(self.NM_CONF, conteudo, 0o644)
                        executar_comando(
                            ['systemctl', 'reload', 'NetworkManager'],
                            timeout=20)
            elif os.path.exists(self.NM_CONF):
                os.remove(self.NM_CONF)
                executar_comando(
                    ['systemctl', 'reload', 'NetworkManager'], timeout=20)
        except Exception as e:
            logger.warning(f"dns NM conf: {e}")

    # ── Encaminhador (binário dnsmasq + serviço PRÓPRIO) ──
    #
    # Usa o executável 'dnsmasq' (já presente com o libvirt via
    # dnsmasq-base, ou instalamos dnsmasq-base) mas roda como um serviço
    # do RRFS (rrfs-dns.service) com configuração isolada. Assim:
    #   - não depende do pacote 'dnsmasq' (que nem sempre tem serviço);
    #   - não mexe no dnsmasq do libvirt nem em /etc/dnsmasq.conf;
    #   - sem a nossa config o serviço simplesmente não existe (nunca
    #     vira um resolvedor aberto na rede).

    def _binario_dnsmasq(self):
        for c in (shutil.which('dnsmasq'), '/usr/sbin/dnsmasq',
                  '/usr/bin/dnsmasq'):
            if c and os.path.exists(c):
                return c
        return None

    def _fwd_conteudo(self, servidores: list) -> str:
        linhas = [
            '# RRFS Proteção OS - encaminhador DNS (gerado automaticamente)',
            f'listen-address={self.IP_ENCAMINHADOR}',
            'bind-interfaces',          # NUNCA escutar na rede
            'port=53',
            'user=nobody',
            'group=nogroup',
            'no-resolv',
            'no-hosts',
            'no-poll',
            'strict-order',
            'cache-size=1000',
        ]
        for ip, porta in servidores:
            linhas.append(f'server={ip}#{porta}')
        return '\n'.join(linhas) + '\n'

    def _fwd_unit(self, binario: str) -> str:
        return (
            '[Unit]\n'
            'Description=RRFS Protecao OS - encaminhador DNS local\n'
            'After=network.target\n'
            'Before=nss-lookup.target\n'
            'Wants=nss-lookup.target\n\n'
            '[Service]\n'
            f'ExecStart={binario} --keep-in-foreground '
            f'--conf-file={self.FWD_CONF} --pid-file=\n'
            'Restart=on-failure\n'
            'RestartSec=3\n\n'
            '[Install]\n'
            'WantedBy=multi-user.target\n'
        )

    def _dnsmasq_aplicar(self, servidores: list):
        """Retorna (ok, erro)."""
        binario = self._binario_dnsmasq()
        if not binario:
            # dnsmasq-base: só o programa, SEM serviço nem listener
            r = executar_comando(
                ['apt-get', 'install', '-y', 'dnsmasq-base'], timeout=600)
            if not r['sucesso']:
                dica = ''
                if 'not permitted' in (r['erro'] + r['saida']).lower():
                    dica = ' (sistema travado: destrave em "Sistema")'
                return False, 'falha ao instalar o dnsmasq-base' + dica
            binario = self._binario_dnsmasq()
            if not binario:
                return False, 'programa dnsmasq não encontrado'

        os.makedirs(self.FWD_DIR, exist_ok=True)
        if not escrever_arquivo(
                self.FWD_CONF, self._fwd_conteudo(servidores), 0o644):
            return False, 'não foi possível gravar a configuração'
        if not escrever_arquivo(
                self.FWD_UNIT, self._fwd_unit(binario), 0o644):
            return False, 'não foi possível criar o serviço rrfs-dns'

        t = executar_comando(
            [binario, '--test', f'--conf-file={self.FWD_CONF}'], timeout=10)
        if not t['sucesso']:
            return False, (
                f"configuração inválida: "
                f"{(t['erro'] or t['saida'])[-150:]}")

        executar_comando(['systemctl', 'daemon-reload'], timeout=20)
        executar_comando(
            ['systemctl', 'enable', self.FWD_SERVICO], timeout=20)
        r = executar_comando(
            ['systemctl', 'restart', self.FWD_SERVICO], timeout=30)
        if not r['sucesso']:
            return False, (
                f"o serviço não iniciou: {(r['erro'] or r['saida'])[-200:]}")
        time.sleep(1.5)
        a = executar_comando(
            ['systemctl', 'is-active', self.FWD_SERVICO], timeout=5)
        if a['saida'].strip() != 'active':
            j = executar_comando(
                ['journalctl', '-u', self.FWD_SERVICO, '-n', '3',
                 '--no-pager', '-o', 'cat'], timeout=10)
            return False, f"o serviço parou logo após iniciar: {j['saida'][-200:]}"
        return True, ''

    def _dnsmasq_remover(self):
        """Remove o serviço e a configuração do encaminhador do RRFS."""
        existe = any(os.path.exists(x) for x in
                     (self.FWD_UNIT, self.FWD_CONF, self.LEGADO_CONF))
        if not existe:
            return
        executar_comando(
            ['systemctl', 'disable', '--now', self.FWD_SERVICO], timeout=30)
        for f in (self.FWD_UNIT, self.FWD_CONF, self.LEGADO_CONF):
            try:
                if os.path.exists(f):
                    os.remove(f)
            except Exception as e:
                logger.warning(f"dns remover {f}: {e}")
        try:
            if os.path.isdir(self.FWD_DIR) and not os.listdir(self.FWD_DIR):
                os.rmdir(self.FWD_DIR)
        except Exception:
            pass
        executar_comando(['systemctl', 'daemon-reload'], timeout=20)

    # ════════════════════════════════════════════════════
    # CONFIGURAR
    # ════════════════════════════════════════════════════

    def configurar(self, preset=None, dns1=None, dns2=None,
                   proteger=True, porta1=53, porta2=53,
                   forcar=False) -> dict:
        if not self._lock.acquire(blocking=False):
            return {'sucesso': False, 'erro': 'Operação em andamento'}
        try:
            nome, servidores, erro = self._resolver_servidores(
                preset, dns1, dns2, porta1, porta2)
            if erro:
                return {'sucesso': False, 'erro': erro}

            # 1) Testar ANTES de mexer em qualquer coisa
            avisos = []
            if not forcar:
                try:
                    self._consulta(*servidores[0])
                except Exception as e:
                    return {
                        'sucesso': False,
                        'erro': (
                            f"O DNS {self._fmt(*servidores[0])} não respondeu "
                            f"({e}). Nada foi alterado. Confira IP e porta, "
                            f"ou use 'aplicar mesmo assim'."
                        ),
                        'teste_falhou': True,
                    }
                for s in servidores[1:]:
                    try:
                        self._consulta(*s)
                    except Exception:
                        avisos.append(
                            f'O DNS secundário {self._fmt(*s)} não respondeu.')

            modo = 'direto' if all(p == 53 for _, p in servidores) \
                else 'encaminhador'

            # 2) Guardar o estado atual para poder voltar
            anterior = ler_arquivo(self.RESOLV, '')
            estava_travado = self._resolv_travado()
            conf_antiga = dict(self._config)

            # 3) Aplicar
            if modo == 'direto':
                self._dnsmasq_remover()
                efetivos = [ip for ip, _ in servidores]
                teste_final = servidores[0]
            else:
                ok, e = self._dnsmasq_aplicar(servidores)
                if not ok:
                    self._dnsmasq_remover()
                    return {'sucesso': False,
                            'erro': f'Encaminhador DNS: {e}'}
                efetivos = [self.IP_ENCAMINHADOR]
                teste_final = (self.IP_ENCAMINHADOR, 53)

            self._nm_bloquear(True)
            if not self._escrever_resolv(efetivos):
                self._restaurar_resolv_texto(anterior)
                return {'sucesso': False,
                        'erro': 'Não foi possível gravar /etc/resolv.conf'}

            # 4) Verificar de novo; se quebrou, volta atrás sozinho
            if not forcar:
                try:
                    self._consulta(*teste_final, timeout=4.0)
                except Exception as e:
                    logger.error(f"dns verificação final falhou: {e}")
                    self._restaurar_resolv_texto(anterior)
                    if modo == 'encaminhador':
                        self._dnsmasq_remover()
                    if estava_travado:
                        executar_comando(
                            ['chattr', '+i', self.RESOLV], timeout=5)
                    self._config = conf_antiga
                    return {
                        'sucesso': False,
                        'erro': (
                            'O DNS foi aplicado mas não funcionou no teste '
                            f'final ({e}). O DNS anterior foi restaurado.'
                        ),
                    }

            if proteger:
                executar_comando(['chattr', '+i', self.RESOLV], timeout=5)

            # 5) Salvar
            p1 = servidores[0]
            p2 = servidores[1] if len(servidores) > 1 else ('', 53)
            self._config.update({
                'dns_primario': p1[0], 'porta_primaria': p1[1],
                'dns_secundario': p2[0], 'porta_secundaria': p2[1],
                'dns_nome': nome,
                'preset': preset if preset in PRESETS else 'personalizado',
                'proteger': bool(proteger),
                'configurado': True,
                'modo': modo,
                'aplicado_em': datetime.now().strftime('%d/%m/%Y %H:%M'),
            })
            self._salvar()

            msg = f'DNS {nome} aplicado'
            if modo == 'encaminhador':
                msg += (' (via encaminhador local, porta personalizada)')
            if proteger:
                msg += ' e protegido'
            return {'sucesso': True, 'mensagem': msg + '!',
                    'modo': modo, 'avisos': avisos}
        except Exception as e:
            logger.error(f"dns configurar: {e}")
            return {'sucesso': False, 'erro': str(e)}
        finally:
            self._lock.release()

    # ════════════════════════════════════════════════════
    # STATUS / VERIFICAÇÃO
    # ════════════════════════════════════════════════════

    def _esperados(self) -> list:
        """Nameservers que o resolv.conf deveria ter."""
        if self._config.get('modo') == 'encaminhador':
            return [self.IP_ENCAMINHADOR]
        out = [self._config.get('dns_primario')]
        if self._config.get('dns_secundario'):
            out.append(self._config['dns_secundario'])
        return [x for x in out if x]

    def _consistente(self) -> bool:
        if not self._config.get('configurado'):
            return True       # nada a impor
        if self._nameservers_resolv()[:3] != self._esperados()[:3]:
            return False
        if self._config.get('modo') == 'encaminhador':
            r = executar_comando(
                ['systemctl', 'is-active', self.FWD_SERVICO], timeout=5)
            if r['saida'].strip() != 'active':
                return False
        return True

    def obter_status(self) -> dict:
        try:
            c = self._config
            modo = c.get('modo', 'direto')
            return {
                'configurado':     c.get('configurado', False),
                'dns_nome':        c.get('dns_nome', '--'),
                'dns_primario':    c.get('dns_primario', ''),
                'porta_primaria':  c.get('porta_primaria', 53),
                'dns_secundario':  c.get('dns_secundario', ''),
                'porta_secundaria': c.get('porta_secundaria', 53),
                'modo':            modo,
                'modo_descricao': (
                    'Encaminhador local (porta personalizada)'
                    if modo == 'encaminhador' else 'Direto'),
                'preset_ativo':    c.get('preset', 'cloudflare')
                                   if c.get('configurado') else '',
                'proteger':        c.get('proteger', True),
                'consistente':     self._consistente(),
                'travado':         self._resolv_travado(),
                'dns_atual':       self._nameservers_resolv(),
                'aplicado_em':     c.get('aplicado_em', '--'),
                'presets':         PRESETS,
                'timestamp':       datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error(f"dns obter_status: {e}")
            return {'configurado': False, 'consistente': False,
                    'travado': False, 'presets': PRESETS,
                    'dns_atual': [], 'erro': str(e)}

    def listar_presets(self) -> dict:
        return PRESETS

    def verificar_e_corrigir(self) -> dict:
        """
        Chamado a cada 5 min. Leve: não testa o servidor remoto (uma
        queda de internet não pode ficar trocando configuração).
        """
        if not self._config.get('configurado'):
            return {'sucesso': True, 'acao': 'nenhuma'}
        if not self._lock.acquire(blocking=False):
            return {'sucesso': True, 'acao': 'ocupado'}
        try:
            if self._consistente():
                if self._config.get('proteger') and not self._resolv_travado():
                    executar_comando(['chattr', '+i', self.RESOLV], timeout=5)
                    return {'sucesso': True, 'acao': 'protecao reativada'}
                return {'sucesso': True, 'acao': 'nenhuma'}

            logger.warning("DNS inconsistente: corrigindo")
            if self._config.get('modo') == 'encaminhador':
                servidores = [(self._config['dns_primario'],
                               int(self._config.get('porta_primaria', 53)))]
                if self._config.get('dns_secundario'):
                    servidores.append((
                        self._config['dns_secundario'],
                        int(self._config.get('porta_secundaria', 53))))
                ok, e = self._dnsmasq_aplicar(servidores)
                if not ok:
                    return {'sucesso': False, 'erro': e}
            self._nm_bloquear(True)
            self._escrever_resolv(self._esperados())
            if self._config.get('proteger'):
                executar_comando(['chattr', '+i', self.RESOLV], timeout=5)
            return {'sucesso': True, 'acao': 'corrigido'}
        except Exception as e:
            logger.error(f"dns verificar_e_corrigir: {e}")
            return {'sucesso': False, 'erro': str(e)}
        finally:
            self._lock.release()
