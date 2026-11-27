#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Notificações KDE - RRFS Proteção OS
Envia notificações desktop via notify-send
Apenas para alertas importantes, não invasivo
"""

import os
import logging
from datetime import datetime

from modulos.utils import executar_comando

logger = logging.getLogger('RRFS.Notificacoes')


class NotificacoesManager:
    """
    Gerencia notificações desktop.
    - Usa notify-send (compatível com KDE Plasma)
    - Apenas alertas importantes
    - Não invasivo
    """

    def __init__(self, base_dir: str):
        self.base_dir = base_dir
        self._habilitado = self._verificar_notify_send()

    def _verificar_notify_send(self) -> bool:
        """Verifica se notify-send está disponível."""
        r = executar_comando(
            'which notify-send 2>/dev/null',
            timeout=3
        )
        return r['sucesso']

    def enviar(
        self,
        titulo: str,
        mensagem: str,
        urgencia: str = 'normal',
        icone: str = 'security-high',
    ) -> dict:
        """
        Envia notificação desktop.

        urgencia: 'low' | 'normal' | 'critical'
        icone: nome do ícone do tema
        """
        if not self._habilitado:
            logger.warning(
                "notify-send não disponível"
            )
            return {
                'sucesso': False,
                'erro': 'notify-send não instalado'
            }

        try:
            # Mapear urgência
            urgencia_map = {
                'info':     'low',
                'warning':  'normal',
                'critical': 'critical',
            }
            urg = urgencia_map.get(urgencia, 'normal')

            # Mapear ícone
            icone_map = {
                'info':     'dialog-information',
                'warning':  'dialog-warning',
                'critical': 'dialog-error',
            }
            if urgencia in icone_map:
                icone = icone_map[urgencia]

            # Enviar notificação para todos os usuários logados
            # (DISPLAY :0 geralmente é o desktop ativo)
            usuarios_ativos = self._obter_usuarios_logados()

            for usuario in usuarios_ativos:
                cmd = (
                    f'sudo -u {usuario} '
                    f'DISPLAY=:0 '
                    f'DBUS_SESSION_BUS_ADDRESS='
                    f'unix:path=/run/user/{usuario["uid"]}/bus '
                    f'notify-send '
                    f'-u {urg} '
                    f'-i {icone} '
                    f'-a "RRFS Proteção" '
                    f'"{titulo}" '
                    f'"{mensagem}"'
                )

                r = executar_comando(cmd, timeout=5)
                if r['sucesso']:
                    logger.info(
                        f"Notificação enviada para "
                        f"{usuario['nome']}: {titulo}"
                    )

            return {
                'sucesso': True,
                'mensagem': 'Notificação enviada'
            }

        except Exception as e:
            logger.error(f"enviar notificação: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def _obter_usuarios_logados(self) -> list:
        """
        Obtém usuários com sessão ativa.
        """
        try:
            r = executar_comando(
                'who | awk \'{print $1}\' | sort -u',
                timeout=5
            )
            if not r['sucesso']:
                return []

            usuarios = []
            for usuario in r['saida'].splitlines():
                usuario = usuario.strip()
                if not usuario:
                    continue

                # Obter UID
                r_uid = executar_comando(
                    f'id -u {usuario} 2>/dev/null',
                    timeout=3
                )
                if r_uid['sucesso']:
                    uid = r_uid['saida'].strip()
                    usuarios.append({
                        'nome': usuario,
                        'uid':  uid,
                    })

            return usuarios

        except Exception as e:
            logger.error(f"_obter_usuarios_logados: {e}")
            return []

    def notificar_critico(
        self, titulo: str, mensagem: str
    ) -> dict:
        """Atalho para notificação crítica."""
        return self.enviar(
            titulo=titulo,
            mensagem=mensagem,
            urgencia='critical',
            icone='security-high',
        )

    def notificar_aviso(
        self, titulo: str, mensagem: str
    ) -> dict:
        """Atalho para aviso."""
        return self.enviar(
            titulo=titulo,
            mensagem=mensagem,
            urgencia='normal',
            icone='dialog-warning',
        )

    def notificar_info(
        self, titulo: str, mensagem: str
    ) -> dict:
        """Atalho para informação."""
        return self.enviar(
            titulo=titulo,
            mensagem=mensagem,
            urgencia='low',
            icone='dialog-information',
        )
