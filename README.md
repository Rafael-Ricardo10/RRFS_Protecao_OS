# 🛡️ RRFS Proteção OS

**Segurança, manutenção e economia de escrita em disco para Debian — automática, com painel web, para quem não é técnico e também para quem programa.**

O RRFS é um serviço que roda em segundo plano no seu Debian (ou derivado) e cuida do que a maioria das pessoas esquece: firewall ligado, antivírus em dia, sistema atualizado, DNS seguro, pastas temporárias na memória e logs sob controle. Você não precisa saber nada de Linux: instala uma vez, e o sistema se mantém sozinho. Quem quer ajustar abre o painel no navegador.

> ⚠️ **Somente Debian e derivados** (Ubuntu, Linux Mint, Pop!_OS, MX, etc. podem funcionar, mas o foco e os testes são Debian). Usa `apt`, `systemd`, `ufw`, `AppArmor` e `chattr`.
> Projeto sem garantia (veja [Avisos](#-avisos-e-limitações)). Leia antes de instalar.

---

## 💡 Filosofia

1. **Linux já é seguro; o que falta é estar bem configurado e monitorado.** O RRFS aplica boas práticas e confere se elas continuam aplicadas.
2. **Host limpo.** O sistema base deve ficar enxuto. Programas de uso diário vão em **Flatpak** (por usuário) e ferramentas de desenvolvimento em containers (**Distrobox**), dentro do `/home` de cada usuário. Assim o host quase não muda e quase nada precisa ser "consertado".
3. **Autônomo.** Ele decide e age sozinho. O painel serve para ver o que está acontecendo e ajustar.
4. **Ler muito, escrever pouco.** Arquivos temporários e caches vão para a RAM. O SSD/HD recebe só o que precisa ser guardado.
5. **Reversível.** Antes de mexer no sistema, o instalador guarda o estado original. A desinstalação **restaura** tudo.
6. **Seguro por padrão.** O painel só responde no próprio computador. Nenhuma porta é aberta na rede.

---

## 🧩 O que ele faz

| Módulo | Função |
|---|---|
| 🦠 **Antivírus** | ClamAV configurado automaticamente: atualização de assinaturas, scan agendado (diário e completo semanal, só na tomada e com o computador ocioso), verificação contínua de **arquivos novos** (Downloads, `/tmp`...) e quarentena com restauração. Em computadores com pouca RAM usa modo econômico (sem daemon residente). |
| 🔥 **Firewall** | UFW com política padrão **bloqueia entrada / libera saída**, regras por serviço/porta/IP/interface, perfis prontos e log. |
| 🔐 **AppArmor** | Ativa e mantém o isolamento de processos em modo seguro (enforce onde é confiável, complain onde pode quebrar apps). |
| 🔒 **Bloqueio do sistema** | `chattr +i` nos binários e bibliotecas (`/usr/bin`, `/usr/lib`, `/usr/share`...). Rede, libvirt (KVM) e a pasta do próprio RRFS ficam sempre livres. Destrava sozinho durante atualizações e trava de novo depois (só se estava travado). |
| 🔄 **Atualizações** | `apt` e Flatpak automáticos, em momento oportuno (ocioso, de madrugada ou forçado após o prazo), **nunca na bateria**. Limpa pacotes órfãos e cache. |
| 📦 **Flatpak** | Lista e atualiza apps do sistema e de cada usuário; remove runtimes sem uso. |
| 🌐 **DNS protegido** | DNS pronto (Cloudflare, Google, Quad9, AdGuard, OpenDNS...) **ou IP + porta personalizados**, inclusive `127.0.0.1:porta` para apps locais (dnscrypt-proxy, Unbound, Pi-hole, AdGuard Home). Testa antes de aplicar e volta atrás sozinho se algo falhar. |
| 🧠 **RAM disk** | `/tmp`, `/var/tmp` e o `~/.cache` de cada usuário na memória (tmpfs), com ajustes para escrever menos no disco. Veja [abaixo](#-ram-disk). |
| 📡 **Monitor de rede** | Velocidade, tráfego total e conexões ativas por interface. |
| 📋 **Logs** | Acompanha logs do RRFS e do sistema, detecta erros e arquiva/zera logs com muitos erros. |
| ⚙️ **Serviços** | Acompanha serviços críticos do sistema. |
| 🤖 **Sistema autônomo** | A cada 30 minutos confere tudo, corrige o que puder, e **avisa só o que importa**, sem repetir o mesmo alerta. |
| 🔔 **Notificações** | Avisos discretos no desktop (KDE/qualquer ambiente com `notify-send`) apenas para o que é importante. |

O **dashboard** mostra o estado de cada módulo, **o que o sistema está fazendo agora**, o que foi feito na última verificação e **quais pastas estão na RAM e quanto cada uma usa**.

---

## ⚙️ Como funciona

```
┌────────────────────────────── Debian ──────────────────────────────┐
│                                                                    │
│  systemd ─► rrfs-protecao.service (root)                           │
│               │                                                    │
│               ├─ Painel web (Flask) ── 127.0.0.1:2562 (só local)   │
│               │     login = senha do root do sistema               │
│               │                                                    │
│               ├─ Sistema autônomo (a cada 30 min)                  │
│               │     firewall · antivírus · atualizações · DNS ·    │
│               │     AppArmor · RAM disk · SSD/TRIM · logs ...      │
│               │                                                    │
│               └─ Módulos: antivirus, firewall, selinux_manager,    │
│                  atualizacoes, flatpak_manager, dns_manager,       │
│                  ramdisk_manager, sistema_lock, monitor_rede,      │
│                  logs_manager, servicos_manager, notificacoes      │
└────────────────────────────────────────────────────────────────────┘
```

- **Um serviço, root, só local.** O painel escuta apenas em `127.0.0.1`. A autenticação usa a senha do root do sistema (verificada no `/etc/shadow`, com suporte a yescrypt) e há limite de tentativas.
- **Proteções do painel:** verificação de `Host` (contra DNS rebinding), verificação de origem (contra CSRF), cookie `SameSite=Strict`, cabeçalhos de segurança.
- **Sem shell com dados externos.** Comandos são executados com listas de argumentos; entradas (interfaces, comentários de regra, nomes de perfil, caminhos) são validadas.
- **Um lock global de pacotes** impede que `apt` e Flatpak rodem ao mesmo tempo.
- **Estado em JSON** (`/opt/rrfs-protecao/dados`), gravado de forma atômica.

### 🧠 RAM disk

O RRFS **verifica antes de aplicar**:

- Se `/tmp` já é tmpfs (Debian 13 já faz isso), **não duplica**: só endurece as opções (`nosuid,nodev,noexec`) por um *drop-in* do systemd.
- Se você já escreveu uma linha própria no `/etc/fstab` para a pasta, **não mexe nela**.
- Tudo o que ele escreve no `fstab` fica entre marcas `RRFS RAMDISK`, com backup do original, validação e `nofail` (um erro nunca impede o boot).
- Montagens novas só valem no **próximo boot** (montar tmpfs sobre `/tmp` com a sessão aberta quebraria o desktop). Nada é apagado: os dados antigos em disco ficam escondidos e voltam se você reverter.

| Pasta | Observação |
|---|---|
| `/tmp` | `noexec,nosuid,nodev` (ou sem `noexec` no **modo programador**) |
| `/var/tmp` | idem |
| `~/.cache` de cada usuário | dono e permissão `0700` corretos |

Também: o `journald` grava em lote (menos escrita; opcionalmente 100% na RAM) e o `sysctl` reduz swap e frequência de gravação. Tamanhos se ajustam à RAM do computador.

> 👨‍💻 **Modo programador:** `noexec` em `/tmp` quebra `pip`, `npm`, `./configure`, compilações e o Distrobox (que compartilha o `/tmp` do host). Se você programa, ative "modo programador" na página RAM disk: `/tmp` continua em RAM com `nosuid,nodev`, mas executável.

### 🌐 DNS com IP e porta

O Linux só aceita a **porta 53** no arquivo de DNS. Para outras portas o RRFS cria um **encaminhador local** (`rrfs-dns.service`, que usa o programa `dnsmasq` já existente), escutando só em `127.0.2.53`, que repassa para o `IP:porta` escolhido. Antes de aplicar, testa o servidor com uma consulta real; depois de aplicar, testa de novo e restaura o DNS anterior se algo falhar.

---

## 📥 Instalação

**Requisitos:** Debian (ou derivado) com `systemd`, acesso root, internet, Python 3.9+.

```bash
git clone https://github.com/Rafael-Ricardo10/RRFS_Protecao_OS.git
cd rrfs-protecao-os
sudo bash install.sh
```

O instalador pode ser executado de **qualquer pasta**, desde que `install.sh`, `main.py`, `requirements.txt`, `modulos/` e `templates/` estejam juntos.

O que ele faz:

1. Verifica Debian, Python e se todos os arquivos do projeto estão presentes.
2. **Salva o estado original** do sistema em `/var/lib/rrfs-backup` (fstab, UFW, ClamAV, AppArmor, GRUB, DNS, serviços, lista de pacotes).
3. Instala as dependências do sistema (sem compiladores nem pacotes `-dev`, para manter o host limpo).
4. Cria um ambiente virtual Python em `/opt/rrfs-protecao/venv` e instala o `requirements.txt`.
5. Copia o programa, cria o serviço systemd e inicia.

Depois, abra **http://localhost:2562** (é `http`, não `https`) e entre com a **senha do usuário root**.

> Se o Firefox insistir em trocar para `https://`, digite o endereço completo com `http://`.

### Estrutura do projeto

```
rrfs-protecao-os/
├── install.sh            # instalador / atualizador / desinstalador
├── main.py               # painel web + agendador
├── requirements.txt      # bibliotecas Python (instaladas em venv)
├── modulos/              # um arquivo por função (veja a tabela acima)
└── templates/            # páginas HTML do painel
```

### Menu do instalador

| Opção | O que faz |
|---|---|
| 1 | Instalar |
| 2 | Reinstalar/atualizar (**mantém seus dados**) |
| 3 | **Desinstalar e restaurar** o sistema (mantém cópia dos dados em `/root`) |
| 4 | Desinstalar **completo** (restaura e apaga os dados) |
| 5 | Reparar |

### Desinstalação

Restaura o sistema ao estado de antes da instalação: remove o RAM disk do `fstab`, devolve configurações do UFW/ClamAV/AppArmor/GRUB/DNS, volta serviços ao estado original, remove ajustes de `sysctl`/`journald`, destrava arquivos (`chattr -i`) e, se você quiser, remove os pacotes que o RRFS instalou. **Reinicie** ao final.

---

## 🔒 Segurança do próprio RRFS

Um programa que roda como root e muda o sistema é, ele mesmo, um alvo. Por isso:

- painel **somente em localhost**, sem nenhuma regra de firewall abrindo a porta;
- sem execução de comandos montados com texto vindo da web;
- escrita atômica de configurações, backups antes de editar arquivos do sistema;
- nada de pacote desnecessário no host; bibliotecas Python isoladas em venv;
- código aberto: **leia antes de instalar**, é o que se espera de qualquer ferramenta de segurança.

Encontrou uma falha? Abra uma *issue* (ou, se for sensível, contate o mantenedor em privado).

---

## ⚠️ Avisos e limitações

- **Não é mágica nem "proteção máxima".** É uma camada de boas práticas automatizadas. ClamAV é um antivírus de assinaturas, não um EDR. Mantenha backups.
- **`chattr +i` não impede um atacante com root** (ele pode desfazer). Protege contra alterações acidentais e processos sem privilégio. Cobre arquivos até 3 níveis de profundidade nas pastas listadas.
- **Com o sistema travado**, `apt install` manual falha de propósito. Destrave na página "Bloqueio" (ou use Flatpak/Distrobox, que é o fluxo recomendado).
- **RAM disk:** o conteúdo some ao desligar. Programas que guardam algo importante em `~/.cache` ou `/var/tmp` perdem isso. Exclua o usuário ou desative a pasta na página RAM disk se precisar.
- **Notebooks:** atualizações e scans pesados esperam a tomada. O ClamAV daemon só liga por padrão com **6 GB de RAM ou mais**.
- **Desenvolvido para Debian 13 (trixie)**, sem garantia em outras versões ou derivados; relate o que encontrar.
- Feito para **desktop/notebook**, não para servidores.
- **Sem garantia de qualquer tipo.** Teste primeiro em uma máquina virtual ou com backup/snapshot.

---

## 🛠️ Desenvolvimento

- Python 3 + Flask. Cada módulo em `modulos/` expõe `obter_status()` e as ações; o `main.py` só liga rotas, agendamento e templates.
- Para rodar sem instalar (apenas para desenvolvimento, como root): `sudo python3 main.py` — o painel sobe em `127.0.0.1:2562`.
- Contribuições são bem-vindas: abra uma *issue* descrevendo o problema ou a ideia antes de um *pull request* grande.

## ❤️ Apoie o projeto

O RRFS_Protecao_OS é um projeto **open source**. Doações são muito bem-vindas e me incentivam a continuar desenvolvendo.

| Forma | Chave |
|---|---|
| **PIX** | `0cd822ec-e5a8-48cb-b17f-a9c4233c7b59` |
| **Bitcoin (BTC)** | `bc1qqz3l07skhpvh4k5dzhcgyh342c76f2y4vmka27` |

**Obrigado pelo apoio!** 🙌

---
