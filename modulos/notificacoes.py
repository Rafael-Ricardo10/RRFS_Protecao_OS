#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Notificações KDE - RRFS Proteção OS
Envia notificações desktop via notify-send (sem shell, sem injeção).
Apenas alertas importantes, não invasivo.
"""

import os
import shutil
import logging

from modulos.utils import obter_usuarios_sistema, rodar_como_usuario

logger = logging.getLogger('RRFS.Notificacoes')

_URGENCIA = {
    'info': 'low', 'low': 'low',
    'warning': 'normal', 'normal': 'normal',
    'critical': 'critical',
}
_ICONE = {
    'info': 'dialog-information', 'low': 'dialog-information',
    'warning': 'dialog-warning', 'normal': 'dialog-warning',
    'critical': 'dialog-error',
}


class NotificacoesManager:

    def __init__(self, base_dir: str):
        self.base_dir = base_dir

    @property
    def _habilitado(self) -> bool:
        return shutil.which('notify-send') is not None

    def _usuarios_com_sessao(self) -> list:
        """Usuários com sessão gráfica/DBus ativa (/run/user/UID/bus)."""
        ativos = []
        for u in obter_usuarios_sistema():
            if os.path.exists(f"/run/user/{u['uid']}/bus"):
                ativos.append(u)
        return ativos

    def enviar(self, titulo: str, mensagem: str,
               urgencia: str = 'normal', icone: str = None) -> dict:
        if not self._habilitado:
            logger.warning("notify-send não disponível")
            return {'sucesso': False, 'erro': 'notify-send não instalado'}
        try:
            urg = _URGENCIA.get(urgencia, 'normal')
            ico = icone or _ICONE.get(urgencia, 'security-high')
            enviados = 0
            for u in self._usuarios_com_sessao():
                r = rodar_como_usuario(u['nome'], [
                    'notify-send', '-u', urg, '-i', ico,
                    '-a', 'RRFS Proteção',
                    str(titulo)[:120], str(mensagem)[:400],
                ], timeout=8)
                if r['sucesso']:
                    enviados += 1
                    logger.info(f"Notificação -> {u['nome']}: {titulo}")
            return {'sucesso': True, 'mensagem': f'{enviados} notificação(ões)'}
        except Exception as e:
            logger.error(f"enviar notificação: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def notificar_critico(self, titulo: str, mensagem: str) -> dict:
        return self.enviar(titulo, mensagem, 'critical')

    def notificar_aviso(self, titulo: str, mensagem: str) -> dict:
        return self.enviar(titulo, mensagem, 'warning')

    def notificar_info(self, titulo: str, mensagem: str) -> dict:
        return self.enviar(titulo, mensagem, 'info')
