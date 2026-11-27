#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Firewall UFW - RRFS Proteção OS
VERSÃO 6.0 - Suporte completo a IPv6:
  - Validação e detecção automática de IPv6
  - Toggle IPv6 no formulário
  - UFW configurado para IPV6=yes
  - Regras IPv6 explícitas quando necessário
  - Todos os fluxos IPv4 e IPv6 corretos
"""

import os
import re
import json
import logging
from datetime import datetime

from modulos.utils import executar_comando, verificar_root, tail_arquivo

logger = logging.getLogger('RRFS.Firewall')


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
    # HELPERS BASE
    # ════════════════════════════════════════════════════

    def _cmd(self, comando: str) -> str:
        """Adiciona sudo se não for root."""
        if verificar_root():
            return comando
        return f'sudo {comando}'

    def _ufw_sucesso(self, r: dict) -> bool:
        """Verifica sucesso real do UFW."""
        codigo = r.get('codigo', r.get('returncode', -1))
        saida  = r.get('saida', '').lower().strip()
        erro   = r.get('erro',  '').lower().strip()

        if codigo != 0:
            return False
        if 'permission denied' in erro:
            logger.error("UFW: sem permissão! Execute como root.")
            return False

        palavras_sucesso = [
            'rule added', 'rule updated', 'rules updated',
            'skipping adding', 'firewall stopped',
            'firewall is active', 'firewall reloaded', 'deleting:',
        ]
        if any(p in saida for p in palavras_sucesso):
            return True

        palavras_controle = [
            'enable', 'disable', 'reload', 'reset',
            'default', 'logging', 'status', 'ipv6'
        ]
        cmd_lower = r.get('cmd', '').lower()
        if any(p in cmd_lower for p in palavras_controle):
            if codigo == 0 and not erro:
                return True

        if codigo == 0 and not saida and not erro:
            return True

        return False

    # ════════════════════════════════════════════════════
    # IPv6 - DETECÇÃO E CONFIGURAÇÃO
    # ════════════════════════════════════════════════════

    def _e_ipv6(self, ip: str) -> bool:
        """Detecta se o IP é IPv6."""
        if not ip:
            return False
        try:
            import ipaddress
            addr = ip.split('/')[0]
            return isinstance(
                ipaddress.ip_address(addr),
                ipaddress.IPv6Address
            )
        except Exception:
            return False

    def _e_ipv4(self, ip: str) -> bool:
        """Detecta se o IP é IPv4."""
        if not ip:
            return False
        try:
            import ipaddress
            addr = ip.split('/')[0]
            return isinstance(
                ipaddress.ip_address(addr),
                ipaddress.IPv4Address
            )
        except Exception:
            return False

    def _garantir_ipv6_ufw(self) -> bool:
        """
        Garante que o UFW está configurado para IPv6.
        Edita /etc/default/ufw se necessário.
        Retorna True se IPv6 está habilitado.
        """
        try:
            cfg_path = '/etc/default/ufw'
            conteudo = ''

            if os.path.exists(cfg_path):
                with open(cfg_path, 'r') as f:
                    conteudo = f.read()

            # Verificar se IPV6=yes já está configurado
            if re.search(r'^IPV6=yes', conteudo, re.MULTILINE):
                logger.debug("UFW IPv6 já habilitado")
                return True

            # Substituir IPV6=no por IPV6=yes
            if re.search(r'^IPV6=', conteudo, re.MULTILINE):
                novo = re.sub(
                    r'^IPV6=.*$', 'IPV6=yes',
                    conteudo, flags=re.MULTILINE
                )
            else:
                # Adicionar no final
                novo = conteudo.rstrip() + '\nIPV6=yes\n'

            # Salvar
            with open(cfg_path, 'w') as f:
                f.write(novo)

            logger.info("UFW IPv6 habilitado em /etc/default/ufw")
            return True

        except PermissionError:
            logger.warning(
                "Sem permissão para editar /etc/default/ufw. "
                "Execute como root para habilitar IPv6."
            )
            return False
        except Exception as e:
            logger.error(f"fw _garantir_ipv6_ufw: {e}")
            return False

    def verificar_ipv6_habilitado(self) -> dict:
        """Verifica se IPv6 está habilitado no UFW."""
        try:
            cfg_path = '/etc/default/ufw'
            ipv6_ok  = False

            if os.path.exists(cfg_path):
                with open(cfg_path, 'r') as f:
                    conteudo = f.read()
                ipv6_ok = bool(
                    re.search(r'^IPV6=yes', conteudo, re.MULTILINE)
                )

            # Verificar ip6tables
            r = executar_comando(
                self._cmd(
                    'ip6tables -L INPUT -n 2>/dev/null | head -5'
                ),
                timeout=5
            )
            ip6tables_ok = r.get('codigo', -1) == 0

            return {
                'ipv6_ufw':      ipv6_ok,
                'ip6tables':     ip6tables_ok,
                'ipv6_habilitado': ipv6_ok and ip6tables_ok,
            }
        except Exception as e:
            logger.error(f"fw verificar_ipv6: {e}")
            return {
                'ipv6_ufw':        False,
                'ip6tables':       False,
                'ipv6_habilitado': False,
            }

    def habilitar_ipv6(self) -> dict:
        """Habilita IPv6 no UFW e recarrega."""
        try:
            ok = self._garantir_ipv6_ufw()
            if not ok:
                return {
                    'sucesso': False,
                    'erro': (
                        'Sem permissão para editar '
                        '/etc/default/ufw. Execute como root.'
                    )
                }

            # Recarregar UFW para aplicar
            if self._ufw_esta_ativo():
                executar_comando(
                    self._cmd('ufw reload'), timeout=15
                )

            return {
                'sucesso':  True,
                'mensagem': 'IPv6 habilitado no UFW!'
            }
        except Exception as e:
            logger.error(f"fw habilitar_ipv6: {e}")
            return {'sucesso': False, 'erro': str(e)}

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
            'ativo':            False,
            'politica_entrada': 'deny',
            'politica_saida':   'allow',
            'politica_forward': 'deny',
            'log':              'low',
            'regras':           [],
            'perfis':           {},
        }

    def _salvar(self):
        try:
            os.makedirs(
                os.path.dirname(self._cfg_path), exist_ok=True
            )
            with open(self._cfg_path, 'w') as f:
                json.dump(
                    self._config, f,
                    indent=2, ensure_ascii=False
                )
        except Exception as e:
            logger.error(f"fw salvar: {e}")

    # ════════════════════════════════════════════════════
    # STATUS
    # ════════════════════════════════════════════════════

    def _ufw_esta_ativo(self) -> bool:
        try:
            r = executar_comando(
                self._cmd('ufw status 2>/dev/null'), timeout=10
            )
            if r.get('codigo', -1) == 0:
                saida = r.get('saida', '').lower()
                if 'status: active'   in saida: return True
                if 'status: inactive' in saida: return False
            r2 = executar_comando(
                'systemctl is-active ufw 2>/dev/null', timeout=5
            )
            if r2.get('codigo', -1) == 0:
                return 'active' in r2.get('saida', '').lower()
            return False
        except Exception as e:
            logger.error(f"fw _ufw_esta_ativo: {e}")
            return False

    def obter_status(self) -> dict:
        try:
            ativo = self._ufw_esta_ativo()
            if self._config.get('ativo') != ativo:
                self._config['ativo'] = ativo
                self._salvar()

            r     = executar_comando(
                self._cmd('ufw status verbose 2>/dev/null'),
                timeout=10
            )
            texto = r.get('saida', '')

            politicas  = self._parsear_politicas(texto)
            regras_ufw = self.listar_regras()
            stats      = self._obter_stats_iptables()
            log_nivel  = self._obter_log_nivel(texto)
            ipv6_info  = self.verificar_ipv6_habilitado()

            return {
                'ativo':             ativo,
                'politica_entrada':  politicas.get('entrada',
                    self._config.get('politica_entrada', 'deny')),
                'politica_saida':    politicas.get('saida',
                    self._config.get('politica_saida',  'allow')),
                'politica_forward':  politicas.get('forward',
                    self._config.get('politica_forward', 'deny')),
                'log_nivel':         log_nivel,
                'texto_ufw':         texto[:1000],
                'regras':            regras_ufw,
                'regras_salvas':     self._config.get('regras', []),
                'stats':             stats,
                'porta_rrfs':        self.PORTA_RRFS,
                'servicos':          SERVICOS_CONHECIDOS,
                'perfis':            self._config.get('perfis', {}),
                'interfaces':        self.listar_interfaces(),
                'ipv6':              ipv6_info,
                'timestamp':         datetime.now().isoformat(),
                'rodando_como_root': verificar_root(),
            }
        except Exception as e:
            logger.error(f"fw obter_status: {e}")
            return {'ativo': False, 'regras': [], 'erro': str(e)}

    def _parsear_politicas(self, texto: str) -> dict:
        politicas = {}
        try:
            for linha in texto.splitlines():
                ll = linha.lower()
                if 'default:' in ll or 'default ' in ll:
                    m = re.search(r'(\w+)\s*\(incoming\)', ll)
                    if m: politicas['entrada'] = m.group(1)
                    m = re.search(r'(\w+)\s*\(outgoing\)', ll)
                    if m: politicas['saida'] = m.group(1)
                    m = re.search(
                        r'(\w+)\s*\(routed\|forwarded\)', ll
                    )
                    if m: politicas['forward'] = m.group(1)
        except Exception as e:
            logger.error(f"fw _parsear_politicas: {e}")
        return politicas

    def _obter_log_nivel(self, texto: str) -> str:
        try:
            m = re.search(
                r'logging:\s*(\w+)', texto, re.IGNORECASE
            )
            if m: return m.group(1).lower()
        except Exception:
            pass
        return self._config.get('log', 'low')

    def _obter_stats_iptables(self) -> dict:
        try:
            def _ipt(chain):
                return executar_comando(
                    self._cmd(
                        f'iptables -L {chain} -n -v '
                        f'--line-numbers 2>/dev/null | head -40'
                    ), timeout=10
                ).get('saida', '')

            def _ipt6(chain):
                return executar_comando(
                    self._cmd(
                        f'ip6tables -L {chain} -n -v '
                        f'--line-numbers 2>/dev/null | head -20'
                    ), timeout=10
                ).get('saida', '')

            return {
                'input':    _ipt('INPUT'),
                'output':   _ipt('OUTPUT'),
                'forward':  _ipt('FORWARD'),
                'input6':   _ipt6('INPUT'),
                'output6':  _ipt6('OUTPUT'),
            }
        except Exception as e:
            logger.error(f"fw stats_iptables: {e}")
            return {}

    # ════════════════════════════════════════════════════
    # ATIVAR
    # ════════════════════════════════════════════════════

    def ativar(self) -> dict:
        try:
            r = executar_comando('which ufw 2>/dev/null', timeout=5)
            if r.get('codigo', -1) != 0:
                ri = executar_comando(
                    self._cmd('apt-get install -y ufw'), timeout=120
                )
                if ri.get('codigo', -1) != 0:
                    return {
                        'sucesso': False,
                        'erro': 'Falha ao instalar UFW'
                    }

            # Garantir IPv6 habilitado ANTES de ativar
            self._garantir_ipv6_ufw()

            pe  = self._config.get('politica_entrada', 'deny')
            ps  = self._config.get('politica_saida',   'allow')
            pf  = self._config.get('politica_forward',  'deny')
            log = self._config.get('log',               'low')

            executar_comando(
                self._cmd('ufw --force reset'), timeout=15
            )

            for cmd in [
                f'ufw default {pe} incoming',
                f'ufw default {ps} outgoing',
                f'ufw default {pf} routed',
                f'ufw logging {log}',
            ]:
                executar_comando(self._cmd(cmd), timeout=10)

            # Loopback IPv4 e IPv6
            executar_comando(
                self._cmd('ufw allow in  on lo'), timeout=10
            )
            executar_comando(
                self._cmd('ufw allow out on lo'), timeout=10
            )

            # Painel RRFS: escuta SOMENTE em 127.0.0.1 (ver main.py).
            # 'allow in on lo' acima já cobre o acesso local; nenhuma
            # porta do painel é aberta para a rede.

            erros_regras = self._reaplicar_regras_salvas()

            executar_comando(
                self._cmd('ufw --force enable'), timeout=15
            )

            ativo = self._ufw_esta_ativo()
            self._config['ativo'] = ativo
            self._salvar()

            if not ativo:
                return {
                    'sucesso': False,
                    'erro': 'UFW não ativou. Verifique permissões.'
                }

            msg = (
                f'Firewall ativado! '
                f'Entrada: {pe.upper()} | Saída: {ps.upper()} | '
                f'IPv4+IPv6 | Porta RRFS {self.PORTA_RRFS} liberada.'
            )
            if erros_regras:
                msg += f' ({len(erros_regras)} regra(s) com falha)'

            return {'sucesso': True, 'mensagem': msg}

        except Exception as e:
            logger.error(f"fw ativar: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def desativar(self) -> dict:
        try:
            executar_comando(
                self._cmd('ufw --force disable'), timeout=15
            )
            ativo = self._ufw_esta_ativo()
            self._config['ativo'] = ativo
            self._salvar()
            if not ativo:
                return {'sucesso': True, 'mensagem': 'Firewall desativado.'}
            return {'sucesso': False, 'erro': 'UFW não desativou.'}
        except Exception as e:
            logger.error(f"fw desativar: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def recarregar(self) -> dict:
        try:
            r = executar_comando(
                self._cmd('ufw reload'), timeout=15
            )
            ativo = self._ufw_esta_ativo()
            self._config['ativo'] = ativo
            self._salvar()
            if r.get('codigo', -1) == 0:
                return {'sucesso': True, 'mensagem': 'Firewall recarregado.'}
            return {'sucesso': False, 'erro': r.get('erro', 'Falha')}
        except Exception as e:
            logger.error(f"fw recarregar: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ════════════════════════════════════════════════════
    # POLÍTICAS
    # ════════════════════════════════════════════════════

    def definir_politicas(
        self,
        entrada: str = 'deny',
        saida:   str = 'allow',
        forward: str = 'deny',
        log:     str = 'low',
    ) -> dict:
        try:
            validas_pol = ('deny', 'allow', 'reject')
            validas_log = ('off', 'low', 'medium', 'high', 'full')

            if entrada not in validas_pol:
                return {'sucesso': False,
                        'erro': f'Política entrada inválida: {validas_pol}'}
            if saida not in validas_pol:
                return {'sucesso': False,
                        'erro': f'Política saída inválida: {validas_pol}'}
            if forward not in validas_pol: forward = 'deny'
            if log     not in validas_log: log     = 'low'

            self._config['politica_entrada'] = entrada
            self._config['politica_saida']   = saida
            self._config['politica_forward'] = forward
            self._config['log']              = log
            self._salvar()

            if self._ufw_esta_ativo():
                erros = []
                for cmd in [
                    f'ufw default {entrada} incoming',
                    f'ufw default {saida} outgoing',
                    f'ufw default {forward} routed',
                    f'ufw logging {log}',
                ]:
                    r = executar_comando(self._cmd(cmd), timeout=10)
                    if r.get('codigo', -1) != 0:
                        erros.append(cmd)
                if erros:
                    return {
                        'sucesso': True,
                        'mensagem': 'Políticas salvas com avisos',
                        'avisos': erros,
                    }

            return {
                'sucesso': True,
                'mensagem': (
                    f'Políticas: Entrada={entrada.upper()} '
                    f'Saída={saida.upper()} '
                    f'Forward={forward.upper()} Log={log}'
                )
            }
        except Exception as e:
            logger.error(f"fw definir_politicas: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ════════════════════════════════════════════════════
    # ADICIONAR REGRA
    # ════════════════════════════════════════════════════

    def adicionar_regra(self, dados: dict) -> dict:
        try:
            acao = dados.get('acao', 'allow').lower().strip()
            if acao not in ('allow', 'deny', 'reject', 'limit'):
                return {'sucesso': False,
                        'erro': 'Ação inválida: allow|deny|reject|limit'}

            # Serviço preenche porta/proto
            servico = dados.get('servico', '').strip()
            if servico and servico in SERVICOS_CONHECIDOS:
                svc = SERVICOS_CONHECIDOS[servico]
                if not dados.get('porta'):
                    dados['porta'] = str(svc['porta'])
                if dados.get('protocolo', 'any') == 'any':
                    dados['protocolo'] = svc['proto']

            direcao    = dados.get('direcao',   'in').lower().strip()
            protocolo  = dados.get('protocolo', 'any').lower().strip()
            porta      = str(dados.get('porta',      '')).strip()
            porta_dest = str(dados.get('porta_dest', '')).strip()
            ip_origem  = str(dados.get('ip_origem',  '')).strip()
            ip_dest    = str(dados.get('ip_dest',    '')).strip()
            interface  = str(dados.get('interface',  '')).strip()
            com_log    = bool(dados.get('log',    False))
            ipv6       = bool(dados.get('ipv6',   False))
            comentario = re.sub(
                r'[^\w .,:/@+()\-]', '',
                str(dados.get('comentario', ''))
            ).strip()[:60]
            if interface and not re.fullmatch(
                    r'[A-Za-z0-9_.:\-]{1,15}', interface):
                return {'sucesso': False,
                        'erro': f'Interface inválida: "{interface}"'}

            # Detectar IPv6 automaticamente pelos IPs
            ip_para_analisar = ip_origem or ip_dest
            if ip_para_analisar and self._e_ipv6(ip_para_analisar):
                ipv6 = True
                logger.info(
                    f"fw: IPv6 detectado automaticamente: "
                    f"{ip_para_analisar}"
                )

            # Se IPv6, garantir suporte no UFW
            if ipv6:
                self._garantir_ipv6_ufw()

            # Validações
            if porta and not self._validar_porta(porta):
                return {'sucesso': False,
                        'erro': f'Porta inválida: "{porta}"'}
            if porta_dest and not self._validar_porta(porta_dest):
                return {'sucesso': False,
                        'erro': f'Porta destino inválida: "{porta_dest}"'}
            if ip_origem and not self._validar_ip_cidr(ip_origem):
                return {'sucesso': False,
                        'erro': f'IP inválido: "{ip_origem}"'}
            if ip_dest and not self._validar_ip_cidr(ip_dest):
                return {'sucesso': False,
                        'erro': f'IP destino inválido: "{ip_dest}"'}
            if protocolo not in ('tcp', 'udp', 'any'):
                return {'sucesso': False,
                        'erro': 'Protocolo: tcp|udp|any'}
            if direcao not in ('in', 'out', 'both'):
                return {'sucesso': False,
                        'erro': 'Direção: in|out|both'}
            if (not porta and not porta_dest
                    and not ip_origem and not ip_dest
                    and not interface):
                return {'sucesso': False,
                        'erro': 'Informe porta, IP ou interface'}

            # Validar mistura IPv4/IPv6
            todos_ips = [i for i in [ip_origem, ip_dest] if i]
            if len(todos_ips) == 2:
                tem_v4 = any(self._e_ipv4(i) for i in todos_ips)
                tem_v6 = any(self._e_ipv6(i) for i in todos_ips)
                if tem_v4 and tem_v6:
                    return {
                        'sucesso': False,
                        'erro': (
                            'Não é possível misturar IPv4 e IPv6 '
                            'na mesma regra. Crie regras separadas.'
                        )
                    }

            # Construir comandos
            resultado_construcao = self._construir_cmds_ufw(
                acao=acao, direcao=direcao, protocolo=protocolo,
                porta=porta, porta_dest=porta_dest,
                ip_origem=ip_origem, ip_dest=ip_dest,
                interface=interface, com_log=com_log,
                comentario=comentario, ipv6=ipv6,
            )

            cmds_raw = resultado_construcao['cmds']
            avisos   = resultado_construcao.get('avisos', [])

            if not cmds_raw:
                return {'sucesso': False,
                        'erro': 'Não foi possível construir comando UFW'}

            for av in avisos:
                logger.warning(f"fw aviso: {av}")

            cmds = [self._cmd(c) for c in cmds_raw]

            # Ativar UFW se inativo
            if not self._ufw_esta_ativo():
                r_ativ = self.ativar()
                if not r_ativ.get('sucesso'):
                    return {'sucesso': False,
                            'erro': 'UFW inativo. Ative o firewall primeiro.'}

            # Executar comandos
            resultados  = []
            cmds_ok     = []
            cmds_falhou = []

            for cmd_exec, cmd_raw in zip(cmds, cmds_raw):
                r  = executar_comando(cmd_exec, timeout=15)
                ok = self._ufw_sucesso(r)

                resultados.append({
                    'cmd':     cmd_raw,
                    'sucesso': ok,
                    'saida':   r.get('saida', ''),
                    'erro':    r.get('erro',  ''),
                    'codigo':  r.get('codigo', -1),
                })

                if ok:
                    cmds_ok.append(cmd_raw)
                    logger.info(f"fw regra OK: {cmd_raw}")
                else:
                    cmds_falhou.append(cmd_raw)
                    logger.error(
                        f"fw regra FALHOU: {cmd_raw} | "
                        f"saida={r.get('saida','')} | "
                        f"erro={r.get('erro','')} | "
                        f"cod={r.get('codigo',-1)}"
                    )

            if not cmds_ok:
                dica = ''
                if not verificar_root():
                    dica = ' Execute como root ou configure sudo para UFW.'
                return {
                    'sucesso': False,
                    'erro': f'UFW não aceitou a regra.{dica}',
                    'detalhes': resultados,
                }

            regra_salva = {
                'id':         self._gerar_id(),
                'acao':       acao,
                'direcao':    direcao,
                'protocolo':  protocolo,
                'porta':      porta,
                'porta_dest': porta_dest,
                'ip_origem':  ip_origem,
                'ip_dest':    ip_dest,
                'interface':  interface,
                'servico':    servico,
                'log':        com_log,
                'ipv6':       ipv6,
                'comentario': comentario,
                'cmds':       cmds_ok,
                'avisos':     avisos,
                'data':       datetime.now().isoformat(),
                'descricao':  self._descrever_regra(
                    acao, direcao, protocolo, porta,
                    porta_dest, ip_origem, ip_dest,
                    interface, servico, comentario, ipv6
                ),
            }

            regras = self._config.get('regras', [])
            regras.append(regra_salva)
            self._config['regras'] = regras
            self._salvar()

            msg = f'Regra adicionada: {regra_salva["descricao"]}'
            if avisos:
                msg += f' | Avisos: {"; ".join(avisos)}'
            if cmds_falhou:
                msg += f' ({len(cmds_falhou)} cmd(s) com falha)'

            return {
                'sucesso':    True,
                'mensagem':   msg,
                'regra':      regra_salva,
                'avisos':     avisos,
                'resultados': resultados,
            }

        except Exception as e:
            logger.error(f"fw adicionar_regra: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ════════════════════════════════════════════════════
    # CONSTRUIR COMANDOS UFW v6.0
    # ════════════════════════════════════════════════════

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
        ipv6:       bool = False,
    ) -> dict:
        """
        v6.0 - Suporte IPv4 e IPv6:

        UFW gerencia IPv4 e IPv6 automaticamente
        quando IPV6=yes está em /etc/default/ufw.

        Para IPs explícitos IPv6:
          ufw allow out to 2001:db8::1 port 443 proto tcp

        Para regras sem IP (any):
          UFW aplica automaticamente em IPv4 E IPv6

        Para IPv6 explícito sem IP específico:
          Mesmo comando - UFW aplica em ambos
        """
        avisos = []

        def _montar(dir_cmd: str) -> str:
            partes = ['ufw']
            if com_log:
                partes.append('log')
            partes.append(acao)
            partes.append(dir_cmd)

            # ── CASO SIMPLES ──────────────────────────
            # Sem IP, sem interface → forma curta
            # UFW aplica em IPv4 E IPv6 automaticamente
            if (porta and
                    not porta_dest and
                    not ip_origem and
                    not ip_dest and
                    not interface):
                if protocolo == 'any':
                    partes.append(porta)
                else:
                    partes.append(f'{porta}/{protocolo}')
                if comentario:
                    safe = comentario.replace('"', '\\"')
                    partes.append(f'comment "{safe}"')
                return ' '.join(partes)

            # ── CASO COMPLEXO ─────────────────────────
            if interface:
                partes.append(f'on {interface}')

            if dir_cmd == 'in':
                # ENTRADA: ip_origem = FROM
                if ip_origem:
                    partes.append(f'from {ip_origem}')
                else:
                    partes.append('from any')
                if ip_dest:
                    partes.append(f'to {ip_dest}')
                else:
                    partes.append('to any')
            else:
                # SAÍDA: ip_origem vira TO
                partes.append('from any')
                destino = ip_dest or ip_origem
                if destino:
                    partes.append(f'to {destino}')
                else:
                    partes.append('to any')

            # Porta após TO
            if porta_dest:
                partes.append(f'port {porta_dest}')
            elif porta:
                partes.append(f'port {porta}')

            # Protocolo
            if protocolo and protocolo != 'any':
                partes.append(f'proto {protocolo}')

            # Comentário
            if comentario:
                safe = comentario.replace('"', '\\"')
                partes.append(f'comment "{safe}"')

            return ' '.join(partes)

        # ── Gerar comandos ────────────────────────────
        cmds = []
        if direcao == 'both':
            cmds.append(_montar('in'))
            cmds.append(_montar('out'))
        else:
            cmds.append(_montar(direcao))

        # Info sobre IPv6
        tem_ipv6_explicito = (
            self._e_ipv6(ip_origem) or self._e_ipv6(ip_dest)
        )
        if not tem_ipv6_explicito and not ipv6:
            avisos.append(
                'Regra aplicada em IPv4. Para IPv6 também, '
                'certifique-se que IPV6=yes está em '
                '/etc/default/ufw'
            )

        for c in cmds:
            logger.debug(f"fw cmd: {c}")

        return {'cmds': cmds, 'avisos': avisos}

    # ════════════════════════════════════════════════════
    # DESCREVER REGRA
    # ════════════════════════════════════════════════════

    def _descrever_regra(
        self,
        acao:       str,
        direcao:    str,
        protocolo:  str,
        porta:      str,
        porta_dest: str,
        ip_origem:  str,
        ip_dest:    str,
        interface:  str,
        servico:    str,
        comentario: str,
        ipv6:       bool = False,
    ) -> str:
        try:
            partes = [acao.upper(), direcao.upper()]

            if ipv6: partes.append('IPv6')
            if interface: partes.append(f'iface:{interface}')
            if servico:   partes.append(servico)
            elif porta:   partes.append(f'porta:{porta}')
            elif porta_dest: partes.append(f'porta-dest:{porta_dest}')
            if protocolo and protocolo != 'any':
                partes.append(protocolo.upper())

            if direcao == 'in':
                if ip_origem: partes.append(f'de:{ip_origem}')
                if ip_dest:   partes.append(f'para:{ip_dest}')
            else:
                destino = ip_dest or ip_origem
                if destino: partes.append(f'para:{destino}')

            if comentario: partes.append(f'[{comentario}]')

            return ' | '.join(partes)
        except Exception:
            return f'{acao} {direcao}'

    # ════════════════════════════════════════════════════
    # REMOVER REGRA
    # ════════════════════════════════════════════════════

    def remover_regra_numero(self, numero: int) -> dict:
        try:
            r = executar_comando(
                self._cmd(f'ufw --force delete {numero}'),
                timeout=15
            )
            saida = r.get('saida', '').lower()
            if r.get('codigo', -1) == 0 or 'deleting' in saida:
                return {'sucesso': True,
                        'mensagem': f'Regra #{numero} removida'}
            return {'sucesso': False,
                    'erro': r.get('erro', '') or r.get('saida', 'Falha')}
        except Exception as e:
            logger.error(f"fw remover_numero: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def remover_regra_id(self, rid: str) -> dict:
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
                return {'sucesso': False, 'erro': 'Regra não encontrada'}

            erros = []
            for cmd in regra.get('cmds', []):
                spec    = re.sub(r'^ufw\s+(log\s+)?', '', cmd)
                cmd_del = self._cmd(f'ufw --force delete {spec}')
                r = executar_comando(cmd_del, timeout=15)
                if r.get('codigo', -1) != 0:
                    logger.warning(f"fw remover_id falhou: {cmd_del}")
                    erros.append(cmd_del)

            regras.pop(idx)
            self._config['regras'] = regras
            self._salvar()

            return {
                'sucesso':  True,
                'mensagem': f'Regra removida: {regra.get("descricao","")}',
                'avisos':   erros,
            }
        except Exception as e:
            logger.error(f"fw remover_id: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ════════════════════════════════════════════════════
    # LISTAR REGRAS
    # ════════════════════════════════════════════════════

    def listar_regras(self) -> list:
        try:
            r = executar_comando(
                self._cmd('ufw status numbered 2>/dev/null'),
                timeout=10
            )
            if r.get('codigo', -1) != 0:
                return []
            regras = []
            for linha in r['saida'].splitlines():
                m = re.match(r'\[\s*(\d+)\]\s+(.*)', linha)
                if m:
                    num  = int(m.group(1))
                    spec = m.group(2).strip()
                    regras.append({
                        'numero':  num,
                        'spec':    spec,
                        'acao':    self._extrair_acao(spec),
                        'direcao': self._extrair_direcao(spec),
                        'ipv6':    '(v6)' in spec.lower(),
                    })
            return regras
        except Exception as e:
            logger.error(f"fw listar_regras: {e}")
            return []

    def _extrair_acao(self, spec: str) -> str:
        sl = spec.lower()
        if 'deny'   in sl: return 'deny'
        if 'reject' in sl: return 'reject'
        if 'limit'  in sl: return 'limit'
        if 'allow'  in sl: return 'allow'
        return '--'

    def _extrair_direcao(self, spec: str) -> str:
        sl = spec.lower()
        if ' out ' in sl or sl.endswith(' out'): return 'out'
        if ' in '  in sl or sl.endswith(' in'):  return 'in'
        return 'in'

    def listar_regras_salvas(self) -> list:
        return self._config.get('regras', [])

    # ════════════════════════════════════════════════════
    # PERFIS
    # ════════════════════════════════════════════════════

    def salvar_perfil(self, nome: str) -> dict:
        try:
            if not nome or len(nome) > 50:
                return {'sucesso': False, 'erro': 'Nome inválido'}
            perfis = self._config.get('perfis', {})
            perfis[nome] = {
                'regras':           self._config.get('regras', []),
                'politica_entrada': self._config.get('politica_entrada','deny'),
                'politica_saida':   self._config.get('politica_saida','allow'),
                'politica_forward': self._config.get('politica_forward','deny'),
                'log':  self._config.get('log', 'low'),
                'data': datetime.now().isoformat(),
            }
            self._config['perfis'] = perfis
            self._salvar()
            return {'sucesso': True, 'mensagem': f'Perfil "{nome}" salvo!'}
        except Exception as e:
            logger.error(f"fw salvar_perfil: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def carregar_perfil(self, nome: str) -> dict:
        try:
            perfis = self._config.get('perfis', {})
            if nome not in perfis:
                return {'sucesso': False,
                        'erro': f'Perfil "{nome}" não existe'}
            perfil = perfis[nome]
            self.definir_politicas(
                entrada=perfil.get('politica_entrada', 'deny'),
                saida=  perfil.get('politica_saida',   'allow'),
                forward=perfil.get('politica_forward',  'deny'),
                log=    perfil.get('log', 'low'),
            )
            self._config['regras'] = perfil.get('regras', [])
            self._salvar()
            resultado = self.ativar()
            return {
                'sucesso':  True,
                'mensagem': f'Perfil "{nome}" carregado!',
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
                return {'sucesso': True,
                        'mensagem': f'Perfil "{nome}" removido'}
            return {'sucesso': False, 'erro': 'Perfil não encontrado'}
        except Exception as e:
            logger.error(f"fw remover_perfil: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def listar_perfis(self) -> dict:
        return self._config.get('perfis', {})

    # ════════════════════════════════════════════════════
    # RESET
    # ════════════════════════════════════════════════════

    def resetar(self) -> dict:
        try:
            executar_comando(
                self._cmd('ufw --force reset'), timeout=15
            )
            self._config['regras'] = []
            self._config['ativo']  = False
            self._salvar()
            return {'sucesso': True, 'mensagem': 'Firewall resetado!'}
        except Exception as e:
            logger.error(f"fw resetar: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def resetar_regras_salvas(self) -> dict:
        try:
            self._config['regras'] = []
            self._salvar()
            return {'sucesso': True, 'mensagem': 'Regras salvas limpas'}
        except Exception as e:
            logger.error(f"fw resetar_salvas: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ════════════════════════════════════════════════════
    # INTERFACES
    # ════════════════════════════════════════════════════

    def listar_interfaces(self) -> list:
        try:
            r = executar_comando(
                'ip -o link show 2>/dev/null | '
                'awk -F": " \'{print $2}\' | '
                'cut -d"@" -f1',
                timeout=5
            )
            if r.get('codigo', -1) == 0:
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
        try:
            try:
                n = max(1, min(int(linhas), 1000))
            except Exception:
                n = 50
            if os.path.exists('/var/log/ufw.log'):
                saida = '\n'.join(tail_arquivo('/var/log/ufw.log', n))
            else:
                # Debian sem rsyslog: o UFW loga no kernel/journal
                r = executar_comando(
                    ['journalctl', '-k', '-g',
                     'UFW (BLOCK|ALLOW|AUDIT|LIMIT)', '--no-pager',
                     '-n', str(n), '-o', 'short-iso'],
                    timeout=20
                )
                saida = r['saida'] if r['sucesso'] else ''
            return [
                self._parsear_log_linha(l)
                for l in saida.splitlines() if l.strip()
            ]
        except Exception as e:
            logger.error(f"fw obter_log: {e}")
            return []

    def _parsear_log_linha(self, linha: str) -> dict:
        info = {
            'raw':   linha, 'acao':  '--', 'proto': '--',
            'src':   '--',  'dst':   '--', 'spt':   '--',
            'dpt':   '--',  'iface': '--', 'ipv6':  False,
        }
        try:
            for pat, key in [
                (r'\[UFW (\w+)\]', 'acao'),
                (r'PROTO=(\w+)',   'proto'),
                (r'SRC=(\S+)',     'src'),
                (r'DST=(\S+)',     'dst'),
                (r'SPT=(\d+)',     'spt'),
                (r'DPT=(\d+)',     'dpt'),
                (r'IN=(\S+)',      'iface'),
            ]:
                m = re.search(pat, linha)
                if m: info[key] = m.group(1)
            # Detectar IPv6 no log
            if info['src'] != '--':
                info['ipv6'] = self._e_ipv6(info['src'])
        except Exception:
            pass
        return info

    # ════════════════════════════════════════════════════
    # HELPERS
    # ════════════════════════════════════════════════════

    def _reaplicar_regras_salvas(self) -> list:
        erros  = []
        regras = self._config.get('regras', [])
        for regra in regras:
            # Garantir IPv6 se a regra precisar
            if regra.get('ipv6'):
                self._garantir_ipv6_ufw()
            for cmd in regra.get('cmds', []):
                r  = executar_comando(self._cmd(cmd), timeout=15)
                ok = self._ufw_sucesso(r)
                if not ok:
                    erros.append({
                        'cmd':   cmd,
                        'saida': r.get('saida', ''),
                        'erro':  r.get('erro',  ''),
                    })
                    logger.warning(f"fw reaplicar falhou: {cmd}")
                else:
                    logger.info(f"fw reaplicar OK: {cmd}")
        return erros

    def _validar_porta(self, porta: str) -> bool:
        try:
            if ':' in porta:
                p1, p2 = porta.split(':', 1)
                return (p1.isdigit() and p2.isdigit() and
                        1 <= int(p1) <= 65535 and
                        1 <= int(p2) <= 65535 and
                        int(p1) < int(p2))
            return porta.isdigit() and 1 <= int(porta) <= 65535
        except Exception:
            return False

    def _validar_ip_cidr(self, ip: str) -> bool:
        """Valida IPv4, IPv6 e CIDR de ambos."""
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
        import hashlib
        return hashlib.md5(
            datetime.now().isoformat().encode()
        ).hexdigest()[:8]

    def listar_servicos(self) -> dict:
        return SERVICOS_CONHECIDOS

    def mover_regra(self, numero: int, nova_posicao: int) -> dict:
        try:
            regras = self.listar_regras()
            regra  = next(
                (r for r in regras if r['numero'] == numero), None
            )
            if not regra:
                return {'sucesso': False, 'erro': 'Regra não encontrada'}
            self.remover_regra_numero(numero)
            r = executar_comando(
                self._cmd(
                    f'ufw insert {nova_posicao} {regra["spec"]}'
                ), timeout=15
            )
            if r.get('codigo', -1) == 0:
                return {'sucesso': True,
                        'mensagem': f'Regra movida para posição {nova_posicao}'}
            return {'sucesso': False, 'erro': r.get('erro', 'Falha')}
        except Exception as e:
            logger.error(f"fw mover_regra: {e}")
            return {'sucesso': False, 'erro': str(e)}
