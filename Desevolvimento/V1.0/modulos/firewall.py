#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Firewall UFW - RRFS Proteção OS
Configuração completa similar ao GUFW:
- Políticas padrão (entrada/saída/forward)
- Regras simples e avançadas
- TCP / UDP / Ambos
- Entrada / Saída
- Por IP, porta, serviço, CIDR
- Log de regras
- Perfis salvos
"""

import os
import re
import json
import logging
from datetime import datetime

from modulos.utils import executar_comando

logger = logging.getLogger('RRFS.Firewall')


# ── Serviços conhecidos (como GUFW) ───────────────────────
SERVICOS_CONHECIDOS = {
    'SSH':          {'porta': 22,    'proto': 'tcp'},
    'HTTP':         {'porta': 80,    'proto': 'tcp'},
    'HTTPS':        {'porta': 443,   'proto': 'tcp'},
    'FTP':          {'porta': 21,    'proto': 'tcp'},
    'SMTP':         {'porta': 25,    'proto': 'tcp'},
    'SMTPS':        {'porta': 465,   'proto': 'tcp'},
    'IMAP':         {'porta': 143,   'proto': 'tcp'},
    'IMAPS':        {'porta': 993,   'proto': 'tcp'},
    'POP3':         {'porta': 110,   'proto': 'tcp'},
    'POP3S':        {'porta': 995,   'proto': 'tcp'},
    'DNS':          {'porta': 53,    'proto': 'any'},
    'DHCP':         {'porta': 67,    'proto': 'udp'},
    'NTP':          {'porta': 123,   'proto': 'udp'},
    'MySQL':        {'porta': 3306,  'proto': 'tcp'},
    'PostgreSQL':   {'porta': 5432,  'proto': 'tcp'},
    'MongoDB':      {'porta': 27017, 'proto': 'tcp'},
    'Redis':        {'porta': 6379,  'proto': 'tcp'},
    'Samba':        {'porta': 445,   'proto': 'tcp'},
    'VNC':          {'porta': 5900,  'proto': 'tcp'},
    'RDP':          {'porta': 3389,  'proto': 'tcp'},
    'OpenVPN':      {'porta': 1194,  'proto': 'udp'},
    'WireGuard':    {'porta': 51820, 'proto': 'udp'},
    'Tor':          {'porta': 9050,  'proto': 'tcp'},
    'Transmission': {'porta': 51413, 'proto': 'any'},
    'KTorrent':     {'porta': 6881,  'proto': 'any'},
    'RRFS Web':     {'porta': 2562,  'proto': 'tcp'},
    'Minecraft':    {'porta': 25565, 'proto': 'tcp'},
    'TeamSpeak':    {'porta': 9987,  'proto': 'udp'},
    'CUPS':         {'porta': 631,   'proto': 'tcp'},
    'mDNS':         {'porta': 5353,  'proto': 'udp'},
}


class FirewallManager:

    PORTA_RRFS = 2562

    def __init__(self, base_dir: str):
        self.base_dir  = base_dir
        self._cfg_path = os.path.join(
            base_dir, 'dados', 'firewall_config.json'
        )
        self._config = self._carregar()

    # ════════════════════════════════════════════════════
    # PERSISTÊNCIA
    # ════════════════════════════════════════════════════

    def _carregar(self) -> dict:
        try:
            if os.path.exists(self._cfg_path):
                with open(self._cfg_path, 'r') as f:
                    return json.load(f)
        except Exception as e:
            logger.error(f"fw carregar: {e}")
        return {
            'ativo':             False,
            'politica_entrada':  'deny',
            'politica_saida':    'allow',
            'politica_forward':  'deny',
            'log':               'low',
            'regras':            [],
            'perfis':            {},
        }

    def _salvar(self):
        try:
            os.makedirs(
                os.path.dirname(self._cfg_path),
                exist_ok=True
            )
            with open(self._cfg_path, 'w') as f:
                json.dump(
                    self._config, f,
                    indent=2,
                    ensure_ascii=False
                )
        except Exception as e:
            logger.error(f"fw salvar: {e}")

    # ════════════════════════════════════════════════════
    # STATUS COMPLETO
    # ════════════════════════════════════════════════════

    def obter_status(self) -> dict:
        try:
            r     = executar_comando(
                'ufw status verbose 2>/dev/null',
                timeout=10
            )
            texto = r.get('saida', '')
            ativo = 'active' in texto.lower()

            politicas = self._parsear_politicas(texto)
            regras_ufw = self.listar_regras()
            stats      = self._obter_stats_iptables()
            log_nivel  = self._obter_log_nivel(texto)

            return {
                'ativo':            ativo,
                'politica_entrada': politicas.get(
                    'entrada',
                    self._config.get(
                        'politica_entrada', 'deny'
                    )
                ),
                'politica_saida':   politicas.get(
                    'saida',
                    self._config.get(
                        'politica_saida', 'allow'
                    )
                ),
                'politica_forward': politicas.get(
                    'forward',
                    self._config.get(
                        'politica_forward', 'deny'
                    )
                ),
                'log_nivel':        log_nivel,
                'texto_ufw':        texto[:1000],
                'regras':           regras_ufw,
                'regras_salvas':    self._config.get(
                    'regras', []
                ),
                'stats':            stats,
                'porta_rrfs':       self.PORTA_RRFS,
                'servicos':         SERVICOS_CONHECIDOS,
                'perfis':           self._config.get(
                    'perfis', {}
                ),
                'timestamp':        datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error(f"fw obter_status: {e}")
            return {
                'ativo':  False,
                'regras': [],
                'erro':   str(e),
            }

    def _parsear_politicas(self, texto: str) -> dict:
        politicas = {}
        try:
            for linha in texto.splitlines():
                ll = linha.lower()
                if 'default:' in ll or 'default ' in ll:
                    # "Default: deny (incoming), allow (outgoing)"
                    m = re.search(
                        r'(\w+)\s*\(incoming\)', ll
                    )
                    if m:
                        politicas['entrada'] = m.group(1)
                    m = re.search(
                        r'(\w+)\s*\(outgoing\)', ll
                    )
                    if m:
                        politicas['saida'] = m.group(1)
                    m = re.search(
                        r'(\w+)\s*\(routed\|forwarded\)',
                        ll
                    )
                    if m:
                        politicas['forward'] = m.group(1)
        except Exception as e:
            logger.error(f"fw _parsear_politicas: {e}")
        return politicas

    def _obter_log_nivel(self, texto: str) -> str:
        try:
            m = re.search(
                r'logging:\s*(\w+)', texto, re.IGNORECASE
            )
            if m:
                return m.group(1).lower()
        except Exception:
            pass
        return self._config.get('log', 'low')

    def _obter_stats_iptables(self) -> dict:
        try:
            r_in = executar_comando(
                'iptables -L INPUT -n -v '
                '--line-numbers 2>/dev/null | head -40',
                timeout=10
            )
            r_out = executar_comando(
                'iptables -L OUTPUT -n -v '
                '--line-numbers 2>/dev/null | head -40',
                timeout=10
            )
            r_fwd = executar_comando(
                'iptables -L FORWARD -n -v '
                '--line-numbers 2>/dev/null | head -20',
                timeout=10
            )
            return {
                'input':   r_in.get('saida', ''),
                'output':  r_out.get('saida', ''),
                'forward': r_fwd.get('saida', ''),
            }
        except Exception as e:
            logger.error(f"fw stats_iptables: {e}")
            return {}

    # ════════════════════════════════════════════════════
    # ATIVAR / DESATIVAR
    # ════════════════════════════════════════════════════

    def ativar(self) -> dict:
        """
        Ativa UFW com políticas desktop padrão:
        entrada: deny | saída: allow
        """
        try:
            r = executar_comando(
                'which ufw 2>/dev/null', timeout=5
            )
            if not r['sucesso']:
                executar_comando(
                    'apt-get install -y ufw',
                    timeout=120
                )

            pe = self._config.get(
                'politica_entrada', 'deny'
            )
            ps = self._config.get(
                'politica_saida', 'allow'
            )
            pf = self._config.get(
                'politica_forward', 'deny'
            )
            log = self._config.get('log', 'low')

            cmds = [
                'ufw --force reset',
                f'ufw default {pe} incoming',
                f'ufw default {ps} outgoing',
                f'ufw default {pf} routed',
                f'ufw logging {log}',
                # Loopback sempre liberado
                'ufw allow in on lo',
                'ufw allow out on lo',
                # Porta RRFS - localhost e LAN
                (
                    f'ufw allow from 127.0.0.1 '
                    f'to any port {self.PORTA_RRFS} '
                    f'proto tcp '
                    f'comment "RRFS Web Local"'
                ),
                (
                    f'ufw allow from 192.168.0.0/16 '
                    f'to any port {self.PORTA_RRFS} '
                    f'proto tcp '
                    f'comment "RRFS Web LAN"'
                ),
                (
                    f'ufw allow from 10.0.0.0/8 '
                    f'to any port {self.PORTA_RRFS} '
                    f'proto tcp '
                    f'comment "RRFS Web LAN2"'
                ),
            ]

            for cmd in cmds:
                r = executar_comando(cmd, timeout=15)
                if not r['sucesso']:
                    logger.warning(
                        f"fw cmd aviso: {cmd}"
                    )

            # Reaplicar regras salvas
            self._reaplicar_regras_salvas()

            # Ativar
            executar_comando(
                'ufw --force enable', timeout=15
            )

            self._config['ativo'] = True
            self._salvar()

            return {
                'sucesso': True,
                'mensagem': (
                    f'Firewall ativado! '
                    f'Entrada: {pe.upper()} | '
                    f'Saída: {ps.upper()} | '
                    f'Porta RRFS {self.PORTA_RRFS} liberada.'
                )
            }
        except Exception as e:
            logger.error(f"fw ativar: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def desativar(self) -> dict:
        try:
            executar_comando(
                'ufw --force disable', timeout=15
            )
            self._config['ativo'] = False
            self._salvar()
            return {
                'sucesso': True,
                'mensagem': 'Firewall desativado.'
            }
        except Exception as e:
            logger.error(f"fw desativar: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def recarregar(self) -> dict:
        try:
            r = executar_comando(
                'ufw reload', timeout=15
            )
            if r['sucesso']:
                return {
                    'sucesso': True,
                    'mensagem': 'Firewall recarregado.'
                }
            return {
                'sucesso': False,
                'erro': r.get('erro', 'Falha')
            }
        except Exception as e:
            logger.error(f"fw recarregar: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ════════════════════════════════════════════════════
    # POLÍTICAS PADRÃO
    # ════════════════════════════════════════════════════

    def definir_politicas(
        self,
        entrada:  str = 'deny',
        saida:    str = 'allow',
        forward:  str = 'deny',
        log:      str = 'low',
    ) -> dict:
        """
        Define políticas padrão do UFW.
        entrada:  deny | allow | reject
        saida:    deny | allow | reject
        forward:  deny | allow | reject
        log:      off | low | medium | high | full
        """
        try:
            validas_pol = ('deny', 'allow', 'reject')
            validas_log = (
                'off', 'low', 'medium', 'high', 'full'
            )

            if entrada not in validas_pol:
                return {
                    'sucesso': False,
                    'erro': f'Política entrada inválida: '
                            f'{validas_pol}'
                }
            if saida not in validas_pol:
                return {
                    'sucesso': False,
                    'erro': f'Política saída inválida: '
                            f'{validas_pol}'
                }
            if log not in validas_log:
                log = 'low'

            cmds = [
                f'ufw default {entrada} incoming',
                f'ufw default {saida} outgoing',
                f'ufw default {forward} routed',
                f'ufw logging {log}',
            ]
            erros = []
            for cmd in cmds:
                r = executar_comando(cmd, timeout=10)
                if not r['sucesso']:
                    erros.append(cmd)

            self._config['politica_entrada'] = entrada
            self._config['politica_saida']   = saida
            self._config['politica_forward'] = forward
            self._config['log']              = log
            self._salvar()

            if erros:
                return {
                    'sucesso': True,
                    'mensagem': (
                        'Políticas aplicadas com avisos'
                    ),
                    'avisos': erros,
                }
            return {
                'sucesso': True,
                'mensagem': (
                    f'Políticas: Entrada={entrada.upper()} '
                    f'Saída={saida.upper()} '
                    f'Forward={forward.upper()} '
                    f'Log={log}'
                )
            }
        except Exception as e:
            logger.error(f"fw definir_politicas: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ════════════════════════════════════════════════════
    # ADICIONAR REGRA (interface completa como GUFW)
    # ════════════════════════════════════════════════════

    def adicionar_regra(self, dados: dict) -> dict:
        """
        Adiciona regra UFW com todos os parâmetros.

        dados = {
          'acao':      'allow' | 'deny' | 'reject' | 'limit',
          'direcao':   'in' | 'out' | 'both',
          'protocolo': 'tcp' | 'udp' | 'any',
          'porta':     '80' | '8080:8090' | '' ,
          'porta_dest': '' (destino),
          'ip_origem': '192.168.1.0/24' | '' ,
          'ip_dest':   '10.0.0.1' | '',
          'interface': 'eth0' | '',
          'servico':   'SSH' | '',   ← preenche porta/proto
          'log':       True | False,
          'comentario': 'texto',
          'v6':        True | False,
        }
        """
        try:
            # ── Validar ação ──────────────────────────
            acao = dados.get('acao', 'allow').lower()
            if acao not in ('allow', 'deny', 'reject', 'limit'):
                return {
                    'sucesso': False,
                    'erro':    'Ação inválida. '
                               'Use: allow|deny|reject|limit'
                }

            # ── Serviço conhecido? ─────────────────────
            servico = dados.get('servico', '').strip()
            if servico and servico in SERVICOS_CONHECIDOS:
                svc = SERVICOS_CONHECIDOS[servico]
                if not dados.get('porta'):
                    dados['porta'] = str(svc['porta'])
                if dados.get('protocolo', 'any') == 'any':
                    dados['protocolo'] = svc['proto']

            # ── Parâmetros ────────────────────────────
            direcao   = dados.get('direcao', 'in').lower()
            protocolo = dados.get(
                'protocolo', 'any'
            ).lower()
            porta      = str(
                dados.get('porta', '')
            ).strip()
            porta_dest = str(
                dados.get('porta_dest', '')
            ).strip()
            ip_origem  = str(
                dados.get('ip_origem', '')
            ).strip()
            ip_dest    = str(
                dados.get('ip_dest', '')
            ).strip()
            interface  = str(
                dados.get('interface', '')
            ).strip()
            com_log    = dados.get('log', False)
            comentario = str(
                dados.get('comentario', '')
            ).strip()
            v6         = dados.get('v6', True)

            # ── Validações ────────────────────────────
            if porta and not self._validar_porta(porta):
                return {
                    'sucesso': False,
                    'erro':    f'Porta inválida: {porta}'
                }
            if ip_origem and not self._validar_ip_cidr(
                ip_origem
            ):
                return {
                    'sucesso': False,
                    'erro': f'IP origem inválido: {ip_origem}'
                }
            if ip_dest and not self._validar_ip_cidr(ip_dest):
                return {
                    'sucesso': False,
                    'erro': f'IP destino inválido: {ip_dest}'
                }
            if protocolo not in ('tcp', 'udp', 'any'):
                return {
                    'sucesso': False,
                    'erro': 'Protocolo: tcp | udp | any'
                }
            if direcao not in ('in', 'out', 'both'):
                return {
                    'sucesso': False,
                    'erro': 'Direção: in | out | both'
                }

            # ── Construir comando(s) UFW ──────────────
            cmds = self._construir_cmds_ufw(
                acao=acao,
                direcao=direcao,
                protocolo=protocolo,
                porta=porta,
                porta_dest=porta_dest,
                ip_origem=ip_origem,
                ip_dest=ip_dest,
                interface=interface,
                com_log=com_log,
                comentario=comentario,
                v6=v6,
            )

            if not cmds:
                return {
                    'sucesso': False,
                    'erro':    'Não foi possível '
                               'construir a regra'
                }

            # ── Executar ──────────────────────────────
            resultados = []
            for cmd in cmds:
                r = executar_comando(cmd, timeout=15)
                resultados.append({
                    'cmd':     cmd,
                    'sucesso': r['sucesso'],
                    'saida':   r.get('saida', ''),
                    'erro':    r.get('erro', ''),
                })
                if not r['sucesso']:
                    logger.warning(
                        f"fw regra falhou: {cmd} | "
                        f"{r.get('erro','')}"
                    )

            # ── Salvar regra na config ─────────────────
            regra_salva = {
                'id':        self._gerar_id(),
                'acao':      acao,
                'direcao':   direcao,
                'protocolo': protocolo,
                'porta':     porta,
                'porta_dest': porta_dest,
                'ip_origem': ip_origem,
                'ip_dest':   ip_dest,
                'interface': interface,
                'servico':   servico,
                'log':       com_log,
                'comentario': comentario,
                'v6':        v6,
                'cmds':      cmds,
                'data':      datetime.now().isoformat(),
                'descricao': self._descrever_regra(dados),
            }

            regras = self._config.get('regras', [])
            regras.append(regra_salva)
            self._config['regras'] = regras
            self._salvar()

            sucesso_geral = any(
                r['sucesso'] for r in resultados
            )
            return {
                'sucesso':    sucesso_geral,
                'mensagem':   f'Regra adicionada: '
                              f'{self._descrever_regra(dados)}',
                'regra':      regra_salva,
                'resultados': resultados,
            }

        except Exception as e:
            logger.error(f"fw adicionar_regra: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def _construir_cmds_ufw(
        self,
        acao:       str,
        direcao:    str,
        protocolo:  str,
        porta:      str,
        porta_dest: str,
        ip_origem:  str,
        ip_dest:    str,
        interface:  str,
        com_log:    bool,
        comentario: str,
        v6:         bool,
    ) -> list:
        """
        Constrói os comandos UFW para a regra.
        Cobre todos os casos do GUFW.
        """
        cmds = []

        def _montar(direcao_cmd: str) -> str:
            """Monta um comando UFW."""
            partes = ['ufw']

            # Log
            if com_log:
                partes.append('log')

            # Ação
            partes.append(acao)

            # Direção
            if direcao_cmd in ('in', 'out'):
                partes.append(direcao_cmd)

            # Interface
            if interface:
                partes.append(f'on {interface}')

            # IP origem e destino
            if ip_origem:
                partes.append(f'from {ip_origem}')
                if porta and direcao_cmd == 'out':
                    partes.append(f'port {porta}')
            else:
                if porta and direcao_cmd == 'out':
                    partes.append(f'from any port {porta}')
                else:
                    partes.append('from any')

            if ip_dest:
                partes.append(f'to {ip_dest}')
                if porta_dest:
                    partes.append(f'port {porta_dest}')
                elif porta and direcao_cmd == 'in':
                    partes.append(f'port {porta}')
            else:
                if porta and direcao_cmd == 'in':
                    partes.append(f'to any port {porta}')
                elif porta_dest:
                    partes.append(
                        f'to any port {porta_dest}'
                    )
                else:
                    partes.append('to any')

            # Protocolo
            if protocolo != 'any':
                partes.append(f'proto {protocolo}')

            # Comentário
            if comentario:
                partes.append(f'comment "{comentario}"')

            return ' '.join(partes)

        # Modo simples: apenas porta sem IP
        # (mais compatível com UFW)
        def _montar_simples() -> list:
            cmds_s = []

            base = f'ufw '
            if com_log:
                base += 'log '
            base += f'{acao} '

            if direcao in ('in', 'out'):
                base += f'{direcao} '

            if interface:
                base += f'on {interface} '

            # Caso: só porta
            if porta and not ip_origem and not ip_dest:
                p = f'{porta}'
                if protocolo != 'any':
                    p += f'/{protocolo}'
                cmds_s.append(
                    f'{base}{p}'
                    + (
                        f' comment "{comentario}"'
                        if comentario else ''
                    )
                )
            # Caso: IP origem com porta
            elif ip_origem and porta:
                cmd = f'{base}from {ip_origem} to any'
                if direcao == 'out':
                    cmd = (
                        f'{base}from {ip_origem} '
                        f'port {porta} to any'
                    )
                else:
                    cmd += f' port {porta}'
                if protocolo != 'any':
                    cmd += f' proto {protocolo}'
                if comentario:
                    cmd += f' comment "{comentario}"'
                cmds_s.append(cmd)
            # Caso: só IP origem
            elif ip_origem and not porta:
                cmd = f'{base}from {ip_origem}'
                if protocolo != 'any':
                    cmd += f' proto {protocolo}'
                if comentario:
                    cmd += f' comment "{comentario}"'
                cmds_s.append(cmd)
            # Caso: IP destino com porta
            elif ip_dest and porta:
                cmd = f'{base}from any to {ip_dest}'
                if porta:
                    cmd += f' port {porta}'
                if protocolo != 'any':
                    cmd += f' proto {protocolo}'
                if comentario:
                    cmd += f' comment "{comentario}"'
                cmds_s.append(cmd)
            # Caso: só IP destino
            elif ip_dest and not porta:
                cmd = f'{base}from any to {ip_dest}'
                if protocolo != 'any':
                    cmd += f' proto {protocolo}'
                if comentario:
                    cmd += f' comment "{comentario}"'
                cmds_s.append(cmd)
            # Caso genérico
            else:
                cmd = f'{base}from any to any'
                if protocolo != 'any':
                    cmd += f' proto {protocolo}'
                if comentario:
                    cmd += f' comment "{comentario}"'
                cmds_s.append(cmd)

            return cmds_s

        if direcao == 'both':
            # Cria regras para entrada E saída
            dados_in  = dict(
                acao=acao, direcao='in',
                protocolo=protocolo, porta=porta,
                porta_dest=porta_dest,
                ip_origem=ip_origem, ip_dest=ip_dest,
                interface=interface, com_log=com_log,
                comentario=comentario, v6=v6
            )
            dados_out = dict(
                acao=acao, direcao='out',
                protocolo=protocolo, porta=porta,
                porta_dest=porta_dest,
                ip_origem=ip_origem, ip_dest=ip_dest,
                interface=interface, com_log=com_log,
                comentario=comentario, v6=v6
            )
            cmds += self._construir_cmds_ufw(**dados_in)
            cmds += self._construir_cmds_ufw(**dados_out)
        else:
            cmds += _montar_simples()

        return cmds

    def _descrever_regra(self, dados: dict) -> str:
        """Gera descrição legível da regra."""
        try:
            acao      = dados.get('acao', 'allow').upper()
            direcao   = dados.get('direcao', 'in').upper()
            proto     = dados.get('protocolo', 'any').upper()
            porta     = dados.get('porta', '')
            ip_orig   = dados.get('ip_origem', '')
            ip_dest   = dados.get('ip_dest', '')
            servico   = dados.get('servico', '')
            comentario = dados.get('comentario', '')

            partes = [acao, direcao]
            if servico:
                partes.append(servico)
            elif porta:
                partes.append(f'porta {porta}')
            if proto != 'ANY':
                partes.append(proto)
            if ip_orig:
                partes.append(f'de {ip_orig}')
            if ip_dest:
                partes.append(f'para {ip_dest}')
            if comentario:
                partes.append(f'[{comentario}]')

            return ' | '.join(partes)
        except Exception:
            return str(dados)

    # ════════════════════════════════════════════════════
    # REMOVER REGRA
    # ════════════════════════════════════════════════════

    def remover_regra_numero(self, numero: int) -> dict:
        """Remove regra pelo número (ufw status numbered)."""
        try:
            r = executar_comando(
                f'ufw --force delete {numero}',
                timeout=15
            )
            if r['sucesso']:
                return {
                    'sucesso': True,
                    'mensagem': f'Regra #{numero} removida'
                }
            return {
                'sucesso': False,
                'erro':    r.get('erro', 'Falha UFW')
            }
        except Exception as e:
            logger.error(f"fw remover_numero: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def remover_regra_id(self, rid: str) -> dict:
        """Remove regra pelo ID interno salvo."""
        try:
            regras = self._config.get('regras', [])
            regra  = None
            idx    = -1

            for i, r in enumerate(regras):
                if str(r.get('id', '')) == str(rid):
                    regra = r
                    idx   = i
                    break

            if not regra:
                return {
                    'sucesso': False,
                    'erro':    'Regra não encontrada'
                }

            # Tentar remover pelo comando original invertido
            erros = []
            for cmd in regra.get('cmds', []):
                cmd_del = cmd.replace(
                    'ufw ', 'ufw --force delete ', 1
                )
                r = executar_comando(cmd_del, timeout=15)
                if not r['sucesso']:
                    erros.append(cmd_del)

            # Remover da lista salva
            regras.pop(idx)
            self._config['regras'] = regras
            self._salvar()

            return {
                'sucesso':  True,
                'mensagem': f'Regra removida: '
                            f'{regra.get("descricao","")}',
                'avisos':   erros,
            }
        except Exception as e:
            logger.error(f"fw remover_id: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def remover_regra_spec(self, spec: str) -> dict:
        """
        Remove regra por especificação UFW.
        Ex: 'allow 80/tcp' ou 'deny from 192.168.1.1'
        """
        try:
            r = executar_comando(
                f'ufw --force delete {spec}',
                timeout=15
            )
            if r['sucesso']:
                return {
                    'sucesso': True,
                    'mensagem': f'Removido: {spec}'
                }
            return {
                'sucesso': False,
                'erro':    r.get('erro', 'Falha')
            }
        except Exception as e:
            logger.error(f"fw remover_spec: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ════════════════════════════════════════════════════
    # LISTAR REGRAS
    # ════════════════════════════════════════════════════

    def listar_regras(self) -> list:
        """Lista regras ativas do UFW (numbered)."""
        try:
            r = executar_comando(
                'ufw status numbered 2>/dev/null',
                timeout=10
            )
            if not r['sucesso']:
                return []

            regras = []
            for linha in r['saida'].splitlines():
                m = re.match(
                    r'\[\s*(\d+)\]\s+(.*)', linha
                )
                if m:
                    num  = int(m.group(1))
                    spec = m.group(2).strip()
                    # Extrair campos
                    regras.append({
                        'numero':  num,
                        'spec':    spec,
                        'acao':    self._extrair_acao(
                            spec
                        ),
                        'direcao': self._extrair_direcao(
                            spec
                        ),
                    })
            return regras
        except Exception as e:
            logger.error(f"fw listar_regras: {e}")
            return []

    def _extrair_acao(self, spec: str) -> str:
        sl = spec.lower()
        if 'deny' in sl:
            return 'deny'
        if 'reject' in sl:
            return 'reject'
        if 'limit' in sl:
            return 'limit'
        if 'allow' in sl:
            return 'allow'
        return '--'

    def _extrair_direcao(self, spec: str) -> str:
        sl = spec.lower()
        if ' out ' in sl or sl.endswith(' out'):
            return 'out'
        if ' in ' in sl or sl.endswith(' in'):
            return 'in'
        return 'in'

    def listar_regras_salvas(self) -> list:
        """Lista regras salvas na config RRFS."""
        return self._config.get('regras', [])

    # ════════════════════════════════════════════════════
    # REORDENAR REGRAS
    # ════════════════════════════════════════════════════

    def mover_regra(
        self, numero: int, nova_posicao: int
    ) -> dict:
        """
        Insere regra na nova posição.
        UFW não tem move nativo - delete e reinsere.
        """
        try:
            # Obter spec da regra atual
            regras = self.listar_regras()
            regra  = None
            for r in regras:
                if r['numero'] == numero:
                    regra = r
                    break

            if not regra:
                return {
                    'sucesso': False,
                    'erro':    'Regra não encontrada'
                }

            spec = regra['spec']

            # Remover
            self.remover_regra_numero(numero)

            # Reinserir na posição
            r = executar_comando(
                f'ufw insert {nova_posicao} {spec}',
                timeout=15
            )
            if r['sucesso']:
                return {
                    'sucesso': True,
                    'mensagem': (
                        f'Regra movida para '
                        f'posição {nova_posicao}'
                    )
                }
            return {
                'sucesso': False,
                'erro':    r.get('erro', 'Falha')
            }
        except Exception as e:
            logger.error(f"fw mover_regra: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ════════════════════════════════════════════════════
    # PERFIS (salvar / carregar conjuntos de regras)
    # ════════════════════════════════════════════════════

    def salvar_perfil(self, nome: str) -> dict:
        """Salva o conjunto atual de regras como perfil."""
        try:
            if not nome or len(nome) > 50:
                return {
                    'sucesso': False,
                    'erro':    'Nome inválido (max 50 chars)'
                }

            perfis = self._config.get('perfis', {})
            perfis[nome] = {
                'regras':           self._config.get(
                    'regras', []
                ),
                'politica_entrada': self._config.get(
                    'politica_entrada', 'deny'
                ),
                'politica_saida':   self._config.get(
                    'politica_saida', 'allow'
                ),
                'politica_forward': self._config.get(
                    'politica_forward', 'deny'
                ),
                'log':              self._config.get(
                    'log', 'low'
                ),
                'data':             datetime.now().isoformat(),
            }
            self._config['perfis'] = perfis
            self._salvar()
            return {
                'sucesso':  True,
                'mensagem': f'Perfil "{nome}" salvo!'
            }
        except Exception as e:
            logger.error(f"fw salvar_perfil: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def carregar_perfil(self, nome: str) -> dict:
        """Carrega perfil salvo e aplica as regras."""
        try:
            perfis = self._config.get('perfis', {})
            if nome not in perfis:
                return {
                    'sucesso': False,
                    'erro':    f'Perfil "{nome}" não existe'
                }

            perfil = perfis[nome]

            # Aplicar políticas
            self.definir_politicas(
                entrada=perfil.get(
                    'politica_entrada', 'deny'
                ),
                saida=perfil.get(
                    'politica_saida', 'allow'
                ),
                forward=perfil.get(
                    'politica_forward', 'deny'
                ),
                log=perfil.get('log', 'low'),
            )

            # Substituir regras salvas
            self._config['regras'] = perfil.get(
                'regras', []
            )
            self._salvar()

            # Reaplicar no UFW
            resultado = self.ativar()

            return {
                'sucesso':  True,
                'mensagem': (
                    f'Perfil "{nome}" carregado e aplicado!'
                ),
                'ativacao': resultado,
            }
        except Exception as e:
            logger.error(f"fw carregar_perfil: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def remover_perfil(self, nome: str) -> dict:
        try:
            perfis = self._config.get('perfis', {})
            if nome in perfis:
                del perfis[nome]
                self._config['perfis'] = perfis
                self._salvar()
                return {
                    'sucesso':  True,
                    'mensagem': f'Perfil "{nome}" removido'
                }
            return {
                'sucesso': False,
                'erro':    'Perfil não encontrado'
            }
        except Exception as e:
            logger.error(f"fw remover_perfil: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def listar_perfis(self) -> dict:
        return self._config.get('perfis', {})

    # ════════════════════════════════════════════════════
    # RESET
    # ════════════════════════════════════════════════════

    def resetar(self) -> dict:
        """Reset completo do UFW e das regras salvas."""
        try:
            executar_comando(
                'ufw --force reset', timeout=15
            )
            self._config['regras'] = []
            self._salvar()
            return {
                'sucesso':  True,
                'mensagem': 'Firewall resetado!'
            }
        except Exception as e:
            logger.error(f"fw resetar: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def resetar_regras_salvas(self) -> dict:
        """Apenas limpa regras salvas (não toca no UFW)."""
        try:
            self._config['regras'] = []
            self._salvar()
            return {
                'sucesso':  True,
                'mensagem': 'Regras salvas limpas'
            }
        except Exception as e:
            logger.error(f"fw resetar_salvas: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ════════════════════════════════════════════════════
    # INTERFACES DE REDE
    # ════════════════════════════════════════════════════

    def listar_interfaces(self) -> list:
        """Lista interfaces de rede disponíveis."""
        try:
            r = executar_comando(
                'ip -o link show 2>/dev/null | '
                'awk -F": " \'{print $2}\' | '
                'cut -d"@" -f1',
                timeout=5
            )
            if r['sucesso']:
                return [
                    i.strip()
                    for i in r['saida'].splitlines()
                    if i.strip() and i.strip() != 'lo'
                ]
        except Exception as e:
            logger.error(f"fw listar_interfaces: {e}")
        return []

    # ════════════════════════════════════════════════════
    # LOG UFW
    # ════════════════════════════════════════════════════

    def obter_log(self, linhas: int = 50) -> list:
        """Retorna últimas linhas do log do UFW."""
        try:
            r = executar_comando(
                f'tail -n {linhas} /var/log/ufw.log '
                f'2>/dev/null || '
                f'journalctl -u ufw --no-pager '
                f'-n {linhas} 2>/dev/null',
                timeout=10
            )
            if r['sucesso'] and r['saida']:
                entradas = []
                for linha in r['saida'].splitlines():
                    if linha.strip():
                        entradas.append(
                            self._parsear_log_linha(linha)
                        )
                return entradas
            return []
        except Exception as e:
            logger.error(f"fw obter_log: {e}")
            return []

    def _parsear_log_linha(self, linha: str) -> dict:
        """Parseia linha do log UFW."""
        info = {
            'raw':    linha,
            'acao':   '--',
            'proto':  '--',
            'src':    '--',
            'dst':    '--',
            'spt':    '--',
            'dpt':    '--',
            'iface':  '--',
        }
        try:
            m = re.search(r'\[UFW (\w+)\]', linha)
            if m:
                info['acao'] = m.group(1)
            m = re.search(r'PROTO=(\w+)', linha)
            if m:
                info['proto'] = m.group(1)
            m = re.search(r'SRC=(\S+)', linha)
            if m:
                info['src'] = m.group(1)
            m = re.search(r'DST=(\S+)', linha)
            if m:
                info['dst'] = m.group(1)
            m = re.search(r'SPT=(\d+)', linha)
            if m:
                info['spt'] = m.group(1)
            m = re.search(r'DPT=(\d+)', linha)
            if m:
                info['dpt'] = m.group(1)
            m = re.search(r'IN=(\S+)', linha)
            if m:
                info['iface'] = m.group(1)
        except Exception:
            pass
        return info

    # ════════════════════════════════════════════════════
    # HELPERS INTERNOS
    # ════════════════════════════════════════════════════

    def _reaplicar_regras_salvas(self):
        """Reaplica todas as regras salvas na config."""
        regras = self._config.get('regras', [])
        for regra in regras:
            for cmd in regra.get('cmds', []):
                r = executar_comando(cmd, timeout=15)
                if not r['sucesso']:
                    logger.warning(
                        f"fw reaplicar falhou: {cmd}"
                    )

    def _validar_porta(self, porta: str) -> bool:
        """Valida porta ou range de portas."""
        try:
            if ':' in porta:
                p1, p2 = porta.split(':', 1)
                return (
                    p1.isdigit() and p2.isdigit() and
                    1 <= int(p1) <= 65535 and
                    1 <= int(p2) <= 65535 and
                    int(p1) < int(p2)
                )
            return (
                porta.isdigit() and
                1 <= int(porta) <= 65535
            )
        except Exception:
            return False

    def _validar_ip_cidr(self, ip: str) -> bool:
        """Valida IP ou CIDR."""
        try:
            import ipaddress
            if '/' in ip:
                ipaddress.ip_network(ip, strict=False)
            else:
                ipaddress.ip_address(ip)
            return True
        except Exception:
            return False

    def _gerar_id(self) -> str:
        """Gera ID único para regra."""
        import hashlib
        return hashlib.md5(
            f"{datetime.now().isoformat()}".encode()
        ).hexdigest()[:8]

    def listar_servicos(self) -> dict:
        """Retorna lista de serviços conhecidos."""
        return SERVICOS_CONHECIDOS
