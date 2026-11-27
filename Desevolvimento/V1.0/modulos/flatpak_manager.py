#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Flatpak Manager - RRFS Proteção OS
Gerencia apps Flatpak por usuário
"""

import os
import json
import logging
import threading
from datetime import datetime

from modulos.utils import (
    executar_comando,
    obter_usuarios_sistema,
)

logger = logging.getLogger('RRFS.Flatpak')


class FlatpakManager:

    def __init__(self, base_dir: str):
        self.base_dir  = base_dir
        self._cfg_path = os.path.join(
            base_dir, 'dados', 'flatpak_config.json'
        )
        self._config     = self._carregar()
        self._atualizando = False
        self._info: dict  = {}

    # ── Config ────────────────────────────────────────────

    def _carregar(self) -> dict:
        try:
            if os.path.exists(self._cfg_path):
                with open(self._cfg_path, 'r') as f:
                    return json.load(f)
        except Exception as e:
            logger.error(f"flatpak carregar: {e}")
        return {
            'instalado': False,
            'historico': [],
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
            logger.error(f"flatpak salvar: {e}")

    # ════════════════════════════════════════════════════
    # STATUS
    # ════════════════════════════════════════════════════

    def obter_status(self) -> dict:
        try:
            instalado  = self._flatpak_instalado()
            apps_sys   = self._listar_apps_sistema()
            usuarios   = obter_usuarios_sistema()
            apps_usr   = {}

            for usr in usuarios:
                apps_usr[usr['nome']] = \
                    self._listar_apps_usuario(usr['nome'])

            return {
                'instalado':     instalado,
                'atualizando':   self._atualizando,
                'info':          self._info,
                'apps_sistema':  apps_sys,
                'apps_usuarios': apps_usr,
                'usuarios':      [
                    u['nome'] for u in usuarios
                ],
                'total_apps':    len(apps_sys) + sum(
                    len(v) for v in apps_usr.values()
                ),
                'historico':     self._config.get(
                    'historico', []
                )[:10],
                'timestamp':     datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error(f"flatpak obter_status: {e}")
            return {
                'instalado': False,
                'erro': str(e)
            }

    def _flatpak_instalado(self) -> bool:
        r = executar_comando(
            'which flatpak 2>/dev/null', timeout=5
        )
        return r['sucesso']

    def _listar_apps_sistema(self) -> list:
        try:
            r = executar_comando(
                'flatpak list --system '
                '--columns=name,application,version '
                '2>/dev/null',
                timeout=15
            )
            if not r['sucesso']:
                return []
            apps = []
            for linha in r['saida'].splitlines():
                if linha.strip():
                    partes = linha.split('\t')
                    apps.append({
                        'nome':       partes[0] if len(partes) > 0 else linha,
                        'id':         partes[1] if len(partes) > 1 else '',
                        'versao':     partes[2] if len(partes) > 2 else '',
                        'instalacao': 'sistema',
                    })
            return apps
        except Exception as e:
            logger.error(
                f"flatpak _listar_apps_sistema: {e}"
            )
            return []

    def _listar_apps_usuario(
        self, usuario: str
    ) -> list:
        try:
            cmd = (
                f'sudo -u {usuario} flatpak list '
                f'--user '
                f'--columns=name,application,version '
                f'2>/dev/null'
            )
            r = executar_comando(cmd, timeout=15)
            if not r['sucesso']:
                return []
            apps = []
            for linha in r['saida'].splitlines():
                if linha.strip():
                    partes = linha.split('\t')
                    apps.append({
                        'nome':       partes[0] if len(partes) > 0 else linha,
                        'id':         partes[1] if len(partes) > 1 else '',
                        'versao':     partes[2] if len(partes) > 2 else '',
                        'instalacao': f'usuario:{usuario}',
                    })
            return apps
        except Exception as e:
            logger.error(
                f"flatpak _listar_apps_usuario "
                f"{usuario}: {e}"
            )
            return []

    # ════════════════════════════════════════════════════
    # ATUALIZAR
    # ════════════════════════════════════════════════════

    def atualizar_todos(self) -> dict:
        """
        Atualiza Flatpak do sistema e de cada usuário.
        Executa: flatpak update -y
        """
        if self._atualizando:
            return {
                'sucesso': False,
                'erro': 'Atualização já em andamento'
            }

        def _rodar():
            self._atualizando = True
            self._info = {
                'inicio':      datetime.now().isoformat(),
                'progresso':   'iniciando...',
                'resultados':  [],
            }
            try:
                usuarios = obter_usuarios_sistema()

                # Sistema (root)
                self._info['progresso'] = \
                    'atualizando sistema...'
                r = executar_comando(
                    'flatpak update -y 2>&1',
                    timeout=300
                )
                self._info['resultados'].append({
                    'escopo':  'sistema',
                    'sucesso': r['sucesso'],
                    'saida':   r['saida'][:300],
                })

                # Cada usuário
                for usr in usuarios:
                    nome = usr['nome']
                    self._info['progresso'] = \
                        f'atualizando {nome}...'

                    r_u = executar_comando(
                        f'sudo -u {nome} '
                        f'flatpak update -y --user '
                        f'2>&1',
                        timeout=180
                    )
                    self._info['resultados'].append({
                        'escopo':  f'usuario:{nome}',
                        'sucesso': r_u['sucesso'],
                        'saida':   r_u['saida'][:300],
                    })
                    logger.info(
                        f"Flatpak update {nome}: "
                        f"{'ok' if r_u['sucesso'] else 'falha'}"
                    )

                # Histórico
                hist = self._config.get('historico', [])
                hist.insert(0, {
                    'data':      datetime.now().isoformat(),
                    'usuarios':  [
                        u['nome'] for u in usuarios
                    ],
                    'resultado': 'concluído',
                })
                self._config['historico'] = hist[:20]
                self._salvar()

                self._info['progresso'] = 'concluído'
                self._info['fim'] = \
                    datetime.now().isoformat()

            except Exception as e:
                logger.error(f"flatpak atualizar: {e}")
                self._info['progresso'] = f'erro: {e}'
            finally:
                self._atualizando = False

        threading.Thread(
            target=_rodar, daemon=True
        ).start()
        return {
            'sucesso': True,
            'mensagem': (
                'Atualização Flatpak iniciada '
                'para todos os usuários!'
            )
        }

    def atualizar_usuario(
        self, usuario: str
    ) -> dict:
        """Atualiza Flatpak de um usuário específico."""
        try:
            r = executar_comando(
                f'sudo -u {usuario} '
                f'flatpak update -y --user 2>&1',
                timeout=180
            )
            if r['sucesso']:
                return {
                    'sucesso': True,
                    'mensagem': (
                        f'Flatpak atualizado para {usuario}'
                    ),
                    'saida': r['saida'][:500],
                }
            return {
                'sucesso': False,
                'erro': r.get('erro', 'Falha'),
                'saida': r.get('saida', ''),
            }
        except Exception as e:
            logger.error(
                f"flatpak atualizar_usuario: {e}"
            )
            return {'sucesso': False, 'erro': str(e)}

    def status(self) -> dict:
        return {
            'ativo': self._atualizando,
            **self._info
        }
