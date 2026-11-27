#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DNS Manager - RRFS Proteção OS
CORRIGIDO: Não mostra erro após configurar
"""

import os
import json
import logging
from datetime import datetime

from modulos.utils import executar_comando

logger = logging.getLogger('RRFS.DNS')

DNS_PRESETS = {
    'cloudflare': {
        'nome':        'Cloudflare',
        'primario':    '1.1.1.1',
        'secundario':  '1.0.0.1',
        'descricao':   'Rápido e privado',
    },
    'google': {
        'nome':        'Google',
        'primario':    '8.8.8.8',
        'secundario':  '8.8.4.4',
        'descricao':   'Estável e confiável',
    },
    'quad9': {
        'nome':        'Quad9',
        'primario':    '9.9.9.9',
        'secundario':  '149.112.112.112',
        'descricao':   'Seguro, bloqueia malware',
    },
    'opendns': {
        'nome':        'OpenDNS',
        'primario':    '208.67.222.222',
        'secundario':  '208.67.220.220',
        'descricao':   'Com filtro de conteúdo',
    },
    'adguard': {
        'nome':        'AdGuard',
        'primario':    '94.140.14.14',
        'secundario':  '94.140.15.15',
        'descricao':   'Bloqueia anúncios e trackers',
    },
}


class DNSManager:

    RESOLV_CONF = '/etc/resolv.conf'

    def __init__(self, base_dir: str):
        self.base_dir  = base_dir
        self._cfg_path = os.path.join(
            base_dir, 'dados', 'dns_config.json'
        )
        self._config = self._carregar()

    def _carregar(self) -> dict:
        try:
            if os.path.exists(self._cfg_path):
                with open(self._cfg_path, 'r') as f:
                    cfg = json.load(f)
                    # CORRIGIDO: Se tiver dns_primario, marcar como configurado
                    if cfg.get('dns_primario') and not cfg.get('configurado'):
                        cfg['configurado'] = True
                    return cfg
        except Exception as e:
            logger.error(f"dns carregar: {e}")
        return {
            'preset':           'cloudflare',
            'dns_primario':     '1.1.1.1',
            'dns_secundario':   '1.0.0.1',
            'dns_nome':         'Cloudflare',
            'proteger':         True,
            'configurado':      False,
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
                    indent=2, ensure_ascii=False
                )
        except Exception as e:
            logger.error(f"dns salvar: {e}")

    def obter_status(self) -> dict:
        try:
            dns_atual    = self._ler_dns_atual()
            travado      = self._verificar_travado()
            consistente  = self._verificar_consistencia(dns_atual)

            return {
                'configurado':      self._config.get('configurado', False),
                'dns_primario':     self._config.get('dns_primario', '--'),
                'dns_secundario':   self._config.get('dns_secundario', '--'),
                'dns_nome':         self._config.get('dns_nome', '--'),
                'proteger':         self._config.get('proteger', True),
                'dns_atual':        dns_atual,
                'travado':          travado,
                'consistente':      consistente,
                'presets':          DNS_PRESETS,
                'preset_ativo':     self._config.get('preset', 'cloudflare'),
                'timestamp':        datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error(f"dns obter_status: {e}")
            return {'configurado': False, 'erro': str(e)}

    def _ler_dns_atual(self) -> list:
        try:
            dns = []
            if os.path.exists(self.RESOLV_CONF):
                with open(self.RESOLV_CONF, 'r') as f:
                    for linha in f:
                        linha = linha.strip()
                        if linha.startswith('nameserver'):
                            ip = linha.split()[-1]
                            dns.append(ip)
            return dns
        except Exception as e:
            logger.error(f"dns _ler_dns_atual: {e}")
            return []

    def _verificar_travado(self) -> bool:
        try:
            r = executar_comando(
                f'lsattr {self.RESOLV_CONF} 2>/dev/null',
                timeout=5
            )
            if r['sucesso']:
                return 'i' in r['saida'].split()[0]
            return False
        except Exception:
            return False

    def _verificar_consistencia(self, dns_atual: list) -> bool:
        try:
            esperado_1 = self._config.get('dns_primario')
            if not esperado_1 or not dns_atual:
                return False
            return esperado_1 in dns_atual
        except Exception:
            return False

    def configurar(
        self,
        preset: str = None,
        dns_primario: str = None,
        dns_secundario: str = None,
        proteger: bool = True,
    ) -> dict:
        try:
            if preset and preset in DNS_PRESETS:
                dados = DNS_PRESETS[preset]
                dns1  = dados['primario']
                dns2  = dados['secundario']
                nome  = dados['nome']
            elif dns_primario:
                if not self._validar_ip(dns_primario):
                    return {
                        'sucesso': False,
                        'erro': 'DNS primário inválido'
                    }
                dns1  = dns_primario
                dns2  = dns_secundario or dns_primario
                nome  = 'Personalizado'
                preset = 'personalizado'
            else:
                return {
                    'sucesso': False,
                    'erro': 'Informe preset ou DNS'
                }

            if dns2 and not self._validar_ip(dns2):
                return {
                    'sucesso': False,
                    'erro': 'DNS secundário inválido'
                }

            self._destravar_resolv()

            conteudo = (
                f'# RRFS Proteção OS - DNS Protegido\n'
                f'# Gerenciado automaticamente\n'
                f'# DNS: {nome}\n'
                f'nameserver {dns1}\n'
            )
            if dns2 and dns2 != dns1:
                conteudo += f'nameserver {dns2}\n'
            conteudo += 'options timeout:2 attempts:3\n'

            with open(self.RESOLV_CONF, 'w') as f:
                f.write(conteudo)
            os.chmod(self.RESOLV_CONF, 0o644)

            if proteger:
                self._travar_resolv()

            self._desabilitar_gerenciadores_dns()

            # CORRIGIDO: Marcar como configurado
            self._config.update({
                'preset':           preset,
                'dns_primario':     dns1,
                'dns_secundario':   dns2,
                'dns_nome':         nome,
                'proteger':         proteger,
                'configurado':      True,  # Sempre True após configurar
            })
            self._salvar()

            return {
                'sucesso': True,
                'mensagem': (
                    f'DNS configurado: {nome} ({dns1})'
                    + (' - Protegido' if proteger else '')
                )
            }
        except Exception as e:
            logger.error(f"dns configurar: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def verificar_e_corrigir(self) -> dict:
        try:
            if not self._config.get('configurado', False):
                return {
                    'sucesso': True,
                    'acao': 'nenhuma - não configurado'
                }

            dns_atual   = self._ler_dns_atual()
            consistente = self._verificar_consistencia(dns_atual)
            travado     = self._verificar_travado()

            if not consistente or not travado:
                logger.warning("DNS inconsistente! Reconfigurando...")
                return self.configurar(
                    preset=self._config.get('preset'),
                    dns_primario=self._config.get('dns_primario'),
                    dns_secundario=self._config.get('dns_secundario'),
                    proteger=self._config.get('proteger', True),
                )
            return {
                'sucesso': True,
                'acao': 'dns ok'
            }
        except Exception as e:
            logger.error(f"dns verificar_e_corrigir: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def _validar_ip(self, ip: str) -> bool:
        try:
            import ipaddress
            ipaddress.ip_address(ip)
            return True
        except Exception:
            return False

    def _travar_resolv(self):
        executar_comando(
            f'chattr +i {self.RESOLV_CONF} 2>/dev/null',
            timeout=5
        )
        logger.info("resolv.conf travado (chattr +i)")

    def _destravar_resolv(self):
        executar_comando(
            f'chattr -i {self.RESOLV_CONF} 2>/dev/null',
            timeout=5
        )

    def _desabilitar_gerenciadores_dns(self):
        try:
            nm_conf = '/etc/NetworkManager/conf.d/rrfs-dns.conf'
            os.makedirs(os.path.dirname(nm_conf), exist_ok=True)
            with open(nm_conf, 'w') as f:
                f.write(
                    '[main]\n'
                    'dns=none\n'
                    'rc-manager=unmanaged\n'
                )

            executar_comando(
                'systemctl disable --now systemd-resolved 2>/dev/null',
                timeout=10
            )
        except Exception as e:
            logger.error(f"dns _desabilitar_gerenciadores: {e}")

    def listar_presets(self) -> dict:
        return DNS_PRESETS
