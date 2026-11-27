#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Flatpak Manager - RRFS Proteção OS
Lista apps Flatpak (sistema + cada usuário) e atualiza.

CORREÇÕES: usa o lock global de pacotes (não colide com o apt),
comandos sem shell/sudo, e cache do status (o painel consultava
todos os usuários a cada refresh).
"""

import os
import json
import time
import shutil
import logging
import threading
from datetime import datetime

from modulos.utils import (
    executar_comando,
    obter_usuarios_sistema,
    rodar_como_usuario,
    salvar_json,
    LOCK_PACOTES,
)

logger = logging.getLogger('RRFS.Flatpak')

_CACHE_TTL = 120  # segundos


class FlatpakManager:

    def __init__(self, base_dir: str):
        self.base_dir  = base_dir
        self._cfg_path = os.path.join(base_dir, 'dados', 'flatpak_config.json')
        self._config      = self._carregar()
        self._atualizando = False
        self._info: dict  = {}
        self._cache = (0.0, None)

    def _carregar(self) -> dict:
        try:
            if os.path.exists(self._cfg_path):
                with open(self._cfg_path, 'r') as f:
                    return json.load(f)
        except Exception as e:
            logger.error(f"flatpak carregar: {e}")
        return {'instalado': False, 'historico': []}

    def _salvar(self):
        salvar_json(self._cfg_path, self._config)

    # ── Status ────────────────────────────────────────────

    def _flatpak_instalado(self) -> bool:
        return shutil.which('flatpak') is not None

    @staticmethod
    def _parse(saida: str, instalacao: str) -> list:
        apps = []
        for linha in saida.splitlines():
            if linha.strip():
                p = linha.split('\t')
                apps.append({
                    'nome':       p[0] if len(p) > 0 else linha,
                    'id':         p[1] if len(p) > 1 else '',
                    'versao':     p[2] if len(p) > 2 else '',
                    'instalacao': instalacao,
                })
        return apps

    def _listar_apps_sistema(self) -> list:
        r = executar_comando(
            ['flatpak', 'list', '--system',
             '--columns=name,application,version'], timeout=20
        )
        return self._parse(r['saida'], 'sistema') if r['sucesso'] else []

    def _listar_apps_usuario(self, usuario: str) -> list:
        r = rodar_como_usuario(usuario, [
            'flatpak', 'list', '--user',
            '--columns=name,application,version'
        ], timeout=20)
        return self._parse(r['saida'], f'usuario:{usuario}') \
            if r['sucesso'] else []

    def obter_status(self) -> dict:
        agora = time.time()
        if self._cache[1] is not None and agora - self._cache[0] < _CACHE_TTL:
            res = dict(self._cache[1])
            res['atualizando'] = self._atualizando
            res['info'] = self._info
            return res
        try:
            if not self._flatpak_instalado():
                return {'instalado': False, 'atualizando': False,
                        'apps_sistema': [], 'apps_usuarios': {},
                        'usuarios': [], 'total_apps': 0}
            usuarios = obter_usuarios_sistema()
            apps_sys = self._listar_apps_sistema()
            apps_usr = {u['nome']: self._listar_apps_usuario(u['nome'])
                        for u in usuarios}
            res = {
                'instalado':     True,
                'atualizando':   self._atualizando,
                'info':          self._info,
                'apps_sistema':  apps_sys,
                'apps_usuarios': apps_usr,
                'usuarios':      [u['nome'] for u in usuarios],
                'total_apps':    len(apps_sys) + sum(
                    len(v) for v in apps_usr.values()),
                'historico':     self._config.get('historico', [])[:10],
                'timestamp':     datetime.now().isoformat(),
            }
            self._cache = (agora, res)
            return res
        except Exception as e:
            logger.error(f"flatpak obter_status: {e}")
            return {'instalado': False, 'erro': str(e)}

    # ── Atualizar ─────────────────────────────────────────

    @staticmethod
    def _atualizar_um(usuario=None) -> dict:
        """Atualiza e remove runtimes sem uso (mantém o host limpo)."""
        if usuario is None:
            r = executar_comando(
                ['flatpak', 'update', '-y', '--noninteractive', '--system'],
                timeout=900)
            executar_comando(
                ['flatpak', 'uninstall', '--unused', '-y',
                 '--noninteractive', '--system'], timeout=300)
        else:
            r = rodar_como_usuario(usuario, [
                'flatpak', 'update', '-y', '--noninteractive', '--user'
            ], timeout=900)
            rodar_como_usuario(usuario, [
                'flatpak', 'uninstall', '--unused', '-y',
                '--noninteractive', '--user'], timeout=300)
        return r

    def atualizar_todos(self) -> dict:
        if not LOCK_PACOTES.acquire(blocking=False):
            return {'sucesso': False,
                    'erro': 'Outra atualização está em andamento'}
        self._atualizando = True            # antes da thread

        def _rodar():
            self._info = {
                'inicio': datetime.now().isoformat(),
                'progresso': 'iniciando...', 'resultados': [],
            }
            try:
                usuarios = obter_usuarios_sistema()
                self._info['progresso'] = 'atualizando sistema...'
                r = self._atualizar_um(None)
                self._info['resultados'].append({
                    'escopo': 'sistema', 'sucesso': r['sucesso'],
                    'saida': r['saida'][-300:]})
                for u in usuarios:
                    nome = u['nome']
                    self._info['progresso'] = f'atualizando {nome}...'
                    r_u = self._atualizar_um(nome)
                    self._info['resultados'].append({
                        'escopo': f'usuario:{nome}',
                        'sucesso': r_u['sucesso'],
                        'saida': r_u['saida'][-300:]})
                hist = self._config.get('historico', [])
                hist.insert(0, {
                    'data': datetime.now().isoformat(),
                    'usuarios': [u['nome'] for u in usuarios],
                    'resultado': 'concluído'})
                self._config['historico'] = hist[:20]
                self._salvar()
                self._cache = (0.0, None)
                self._info['progresso'] = 'concluído'
                self._info['fim'] = datetime.now().isoformat()
            except Exception as e:
                logger.error(f"flatpak atualizar: {e}")
                self._info['progresso'] = f'erro: {e}'
            finally:
                self._atualizando = False
                LOCK_PACOTES.release()

        threading.Thread(target=_rodar, daemon=True).start()
        return {'sucesso': True,
                'mensagem': 'Atualização Flatpak iniciada para todos os usuários!'}

    def atualizar_usuario(self, usuario: str) -> dict:
        from modulos.utils import validar_usuario
        if not validar_usuario(usuario):
            return {'sucesso': False, 'erro': 'Usuário inválido'}
        if not LOCK_PACOTES.acquire(blocking=False):
            return {'sucesso': False,
                    'erro': 'Outra atualização está em andamento'}
        try:
            r = self._atualizar_um(usuario)
            self._cache = (0.0, None)
            if r['sucesso']:
                return {'sucesso': True,
                        'mensagem': f'Flatpak atualizado para {usuario}',
                        'saida': r['saida'][-500:]}
            return {'sucesso': False, 'erro': r.get('erro', 'Falha'),
                    'saida': r.get('saida', '')}
        except Exception as e:
            logger.error(f"flatpak atualizar_usuario: {e}")
            return {'sucesso': False, 'erro': str(e)}
        finally:
            LOCK_PACOTES.release()

    def status(self) -> dict:
        return {'ativo': self._atualizando, **self._info}
