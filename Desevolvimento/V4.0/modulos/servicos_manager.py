#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Serviços Manager - RRFS Proteção OS
Gerencia serviços systemd com proteção
"""

import os
import re
import json
import logging
from datetime import datetime

from modulos.utils import executar_comando

logger = logging.getLogger('RRFS.Servicos')


class ServicosManager:
    """
    Gerencia serviços do sistema.
    - Lista serviços
    - Inicia/Para/Reinicia
    - Protege serviços críticos
    - Reinstala pacotes removidos
    """

    # Serviços críticos que NÃO podem ser parados/desabilitados
    SERVICOS_PROTEGIDOS = [
        'rrfs-protecao',
        'clamav-daemon',
        'clamav-freshclam',
        'ufw',
        'apparmor',
        'systemd-resolved',
        'NetworkManager',
        'ssh',
        'sshd',
    ]

    # Pacotes críticos que devem ser reinstalados se removidos
    PACOTES_CRITICOS = {
        'clamav-daemon':     'clamav clamav-daemon',
        'clamav-freshclam':  'clamav-freshclam',
        'ufw':               'ufw',
        'apparmor':          'apparmor apparmor-utils',
        'NetworkManager':    'network-manager',
    }

    def __init__(self, base_dir: str):
        self.base_dir = base_dir
        self._cfg_path = os.path.join(
            base_dir, 'dados', 'servicos_config.json'
        )
        self._config = self._carregar()

    def _carregar(self) -> dict:
        try:
            if os.path.exists(self._cfg_path):
                with open(self._cfg_path, 'r') as f:
                    return json.load(f)
        except Exception as e:
            logger.error(f"servicos carregar: {e}")
        return {
            'auto_restart':     True,
            'auto_reinstall':   True,
            'historico_acoes':  [],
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
            logger.error(f"servicos salvar: {e}")

    def obter_status(self) -> dict:
        """Lista todos os serviços do sistema."""
        try:
            servicos = self._listar_servicos()

            # Filtrar apenas os principais
            principais = [
                s for s in servicos
                if self._e_servico_relevante(s['nome'])
            ]

            return {
                'servicos':         principais[:100],
                'total':            len(principais),
                'protegidos':       self.SERVICOS_PROTEGIDOS,
                'auto_restart':     self._config.get('auto_restart', True),
                'auto_reinstall':   self._config.get('auto_reinstall', True),
                'historico':        self._config.get('historico_acoes', [])[:20],
                'timestamp':        datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error(f"servicos obter_status: {e}")
            return {'erro': str(e)}

    def _listar_servicos(self) -> list:
        """Lista serviços systemd."""
        try:
            r = executar_comando(
                'systemctl list-units --type=service --all '
                '--no-pager --no-legend',
                timeout=15
            )
            if not r['sucesso']:
                return []

            servicos = []
            for linha in r['saida'].splitlines():
                if not linha.strip():
                    continue

                partes = linha.split()
                if len(partes) < 4:
                    continue

                nome = partes[0].replace('.service', '')
                load = partes[1]
                active = partes[2]
                sub = partes[3]

                servicos.append({
                    'nome':      nome,
                    'load':      load,
                    'active':    active,
                    'sub':       sub,
                    'protegido': nome in self.SERVICOS_PROTEGIDOS,
                })

            return servicos
        except Exception as e:
            logger.error(f"_listar_servicos: {e}")
            return []

    def _e_servico_relevante(self, nome: str) -> bool:
        """Filtra apenas serviços relevantes."""
        # Mostrar serviços protegidos sempre
        if nome in self.SERVICOS_PROTEGIDOS:
            return True

        # Mostrar serviços de rede, segurança, sistema
        relevantes = [
            'network', 'ssh', 'firewall', 'ufw', 'fail2ban',
            'clamav', 'apparmor', 'selinux', 'flatpak',
            'libvirt', 'docker', 'nginx', 'apache',
            'mysql', 'postgresql', 'mongodb', 'redis',
        ]

        return any(r in nome.lower() for r in relevantes)

    def buscar_servico(self, termo: str) -> dict:
        """Busca serviços por nome."""
        try:
            servicos = self._listar_servicos()

            resultados = [
                s for s in servicos
                if termo.lower() in s['nome'].lower()
            ]

            return {
                'sucesso':    True,
                'termo':      termo,
                'resultados': resultados[:50],
                'total':      len(resultados),
            }
        except Exception as e:
            logger.error(f"buscar_servico: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def iniciar_servico(self, nome: str) -> dict:
        """Inicia um serviço."""
        try:
            r = executar_comando(
                f'systemctl start {nome}.service',
                timeout=30
            )

            self._registrar_acao('iniciar', nome, r['sucesso'])

            if r['sucesso']:
                return {
                    'sucesso':  True,
                    'mensagem': f'Serviço {nome} iniciado'
                }
            return {
                'sucesso': False,
                'erro': r.get('erro', 'Falha ao iniciar')
            }
        except Exception as e:
            logger.error(f"iniciar_servico: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def parar_servico(self, nome: str) -> dict:
        """Para um serviço (se não for protegido)."""
        try:
            if nome in self.SERVICOS_PROTEGIDOS:
                return {
                    'sucesso': False,
                    'erro': (
                        f'Serviço {nome} é protegido e não pode ser parado! '
                        f'Ele é essencial para a segurança do sistema.'
                    )
                }

            r = executar_comando(
                f'systemctl stop {nome}.service',
                timeout=30
            )

            self._registrar_acao('parar', nome, r['sucesso'])

            if r['sucesso']:
                return {
                    'sucesso':  True,
                    'mensagem': f'Serviço {nome} parado'
                }
            return {
                'sucesso': False,
                'erro': r.get('erro', 'Falha ao parar')
            }
        except Exception as e:
            logger.error(f"parar_servico: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def reiniciar_servico(self, nome: str) -> dict:
        """Reinicia um serviço."""
        try:
            r = executar_comando(
                f'systemctl restart {nome}.service',
                timeout=30
            )

            self._registrar_acao('reiniciar', nome, r['sucesso'])

            if r['sucesso']:
                return {
                    'sucesso':  True,
                    'mensagem': f'Serviço {nome} reiniciado'
                }
            return {
                'sucesso': False,
                'erro': r.get('erro', 'Falha ao reiniciar')
            }
        except Exception as e:
            logger.error(f"reiniciar_servico: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def habilitar_servico(self, nome: str) -> dict:
        """Habilita serviço no boot."""
        try:
            r = executar_comando(
                f'systemctl enable {nome}.service',
                timeout=15
            )

            self._registrar_acao('habilitar', nome, r['sucesso'])

            if r['sucesso']:
                return {
                    'sucesso':  True,
                    'mensagem': f'Serviço {nome} habilitado no boot'
                }
            return {
                'sucesso': False,
                'erro': r.get('erro', 'Falha ao habilitar')
            }
        except Exception as e:
            logger.error(f"habilitar_servico: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def desabilitar_servico(self, nome: str) -> dict:
        """Desabilita serviço no boot (se não for protegido)."""
        try:
            if nome in self.SERVICOS_PROTEGIDOS:
                return {
                    'sucesso': False,
                    'erro': (
                        f'Serviço {nome} é protegido e não pode ser desabilitado! '
                        f'Ele é essencial para a segurança do sistema.'
                    )
                }

            r = executar_comando(
                f'systemctl disable {nome}.service',
                timeout=15
            )

            self._registrar_acao('desabilitar', nome, r['sucesso'])

            if r['sucesso']:
                return {
                    'sucesso':  True,
                    'mensagem': f'Serviço {nome} desabilitado no boot'
                }
            return {
                'sucesso': False,
                'erro': r.get('erro', 'Falha ao desabilitar')
            }
        except Exception as e:
            logger.error(f"desabilitar_servico: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def verificar_servicos_criticos(self) -> dict:
        """
        Verifica se serviços críticos estão rodando.
        Reinicia se estiverem parados.
        Reinstala pacotes se foram removidos.
        """
        try:
            acoes = []

            for servico in self.SERVICOS_PROTEGIDOS:
                # Verificar se está rodando
                r = executar_comando(
                    f'systemctl is-active {servico}.service 2>/dev/null',
                    timeout=5
                )

                if not r['sucesso'] or 'active' not in r.get('saida', ''):
                    # Serviço parado - tentar iniciar
                    if self._config.get('auto_restart', True):
                        logger.warning(
                            f"Serviço crítico {servico} parado! Iniciando..."
                        )
                        self.iniciar_servico(servico)
                        acoes.append(f"Reiniciado: {servico}")

                # Verificar se pacote foi removido
                if servico in self.PACOTES_CRITICOS:
                    r_pkg = executar_comando(
                        f'dpkg -l | grep "^ii.*{servico}" 2>/dev/null',
                        timeout=5
                    )

                    if not r_pkg['sucesso'] or not r_pkg.get('saida'):
                        # Pacote removido - reinstalar
                        if self._config.get('auto_reinstall', True):
                            logger.error(
                                f"Pacote crítico {servico} removido! Reinstalando..."
                            )
                            pkgs = self.PACOTES_CRITICOS[servico]
                            r_install = executar_comando(
                                f'apt-get install -y {pkgs}',
                                timeout=120
                            )
                            if r_install['sucesso']:
                                acoes.append(f"Reinstalado: {servico}")
                                self.iniciar_servico(servico)

            return {
                'sucesso': True,
                'acoes':   acoes,
                'total':   len(acoes),
            }
        except Exception as e:
            logger.error(f"verificar_servicos_criticos: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def _registrar_acao(self, acao: str, servico: str, sucesso: bool):
        """Registra ação no histórico."""
        try:
            hist = self._config.get('historico_acoes', [])
            hist.insert(0, {
                'acao':    acao,
                'servico': servico,
                'sucesso': sucesso,
                'data':    datetime.now().isoformat(),
            })
            self._config['historico_acoes'] = hist[:100]
            self._salvar()
        except Exception as e:
            logger.error(f"_registrar_acao: {e}")
