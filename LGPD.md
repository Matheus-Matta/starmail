# StarMail e a LGPD

Este documento descreve como o StarMail trata dados pessoais à luz da Lei
Geral de Proteção de Dados (Lei nº 13.709/2018, "LGPD"). Ele mostra o que
o software faz e o que fica a cargo de quem opera o serviço.

> **Não é parecer jurídico.** O software oferece as medidas técnicas, mas a
> conformidade depende também de contratos, processos e decisões de quem
> opera o serviço. Valide este documento e os modelos em `docs/lgpd/` com
> um advogado antes de oferecer o serviço a clientes.

## 1. Papéis

O StarMail é operado como **provedor de e-mail para organizações**
(tenants). Isso define dois papéis diferentes (LGPD, art. 5º, VI e VII):

| Dados | Quem é o controlador | Papel do operador do StarMail |
| --- | --- | --- |
| Conteúdo das caixas (e-mails, contatos, calendários), cadastro dos usuários finais (endereço, nome), eventos de auditoria sobre eles | **A organização cliente (tenant)** | **Operador** (art. 39): trata só conforme as instruções do cliente, previstas no contrato |
| Contas de administração da plataforma, contatos de segurança, registros de segurança e de acesso, faturamento | **O operador do StarMail** | **Controlador** |

Consequências práticas:

- Pedidos de titulares sobre e-mails e caixas vão primeiro ao tenant, que
  é o controlador. A plataforma dá a ele as ferramentas para responder
  (seção 4).
- O contrato com cada cliente precisa das cláusulas de operador. Há um
  modelo em [docs/lgpd/contrato-operador.md](docs/lgpd/contrato-operador.md).
- Pelos dados em que é controlador, o operador do StarMail publica um aviso
  de privacidade (modelo em
  [docs/lgpd/aviso-privacidade.md](docs/lgpd/aviso-privacidade.md)) e
  indica um encarregado (seção 6).

## 2. Inventário de dados (registro das operações, art. 37)

O que o StarMail guarda, onde, por quê e por quanto tempo. Os prazos
configuráveis têm o padrão indicado. `GET /privacy` publica os valores em
vigor.

| Dado | Onde | Finalidade | Base legal (art. 7º) | Retenção |
| --- | --- | --- | --- | --- |
| E-mails, contatos, calendários dos usuários | Célula do tenant (volume cifrado com LUKS, uma chave por tenant e host) | Prestar o serviço de e-mail | Contrato com o tenant (V); o tenant define a sua própria base | Enquanto o tenant mantiver; excluir o tenant apaga células e chaves (*crypto-shredding*) |
| Cópias de segurança das células | Armazenamento de backup (local ou S3), cifrado | Recuperação de desastre | Contrato (V) e segurança (art. 46) | Política de backup do tenant (`backup-policy`) |
| Cadastro da caixa: endereço, nome, sobrenome, id externo (SCIM) | Banco do control plane (`mailboxes`) | Provisionar e administrar as caixas | Contrato (V) | Enquanto a caixa existir |
| Origem de migração: servidor e usuário de origem (senha cifrada) | `mail_migrations` | Importar a caixa antiga | Contrato (V) | Enquanto o tenant existir |
| Identificadores de administradores (assunto OIDC) e papéis | `role_bindings` | Controle de acesso | Legítimo interesse (IX) e contrato (V) | Enquanto o papel existir |
| Contatos de segurança do tenant | `tenant_security_contacts` | Avisos de segurança (ex.: rotação de chaves) | Legítimo interesse (IX) e segurança (art. 46) | Até o tenant removê-los |
| E-mails de aviso enviados (destinatários, texto) | `notification_emails` | Entregar os avisos de segurança | Legítimo interesse (IX) | `STARMAIL_NOTICE_RETENTION_DAYS` (30 dias) depois de enviados ou desistidos |
| Respostas em cache de requisições idempotentes (podem conter endereços e nomes) | `idempotency_keys` | Evitar operações duplicadas em novas tentativas | Legítimo interesse (IX) | `STARMAIL_IDEMPOTENCY_RETENTION_DAYS` (7 dias) |
| Trilha de auditoria (quem fez o quê, inclusive endereços nos metadados) | `audit_events` e arquivo com Object Lock | Segurança, responsabilização, prova (art. 37) | Obrigação legal/regulatória (II) e exercício regular de direitos (VI) | Banco: `STARMAIL_AUDIT_RETENTION_DAYS` (padrão: mantém). Arquivo: `STARMAIL_AUDIT_ARCHIVE_RETENTION_DAYS` (7 anos) |
| Entregas de webhook (eventos, inclusive endereços) | `webhook_deliveries` | Notificar os sistemas do tenant | Contrato (V) | 30 dias depois de concluídas |
| Endereços IP nos limites de requisição | `rate_limit_buckets` (tabela não persistida em disco) | Conter abuso e ataques | Legítimo interesse (IX) | Minutos: apagados quando o limite se recompõe |
| IP do cliente e domínio nos logs do edge de e-mail e da API | Logs dos contêineres | Segurança e registros de acesso | Obrigação legal (II): Marco Civil, art. 15 | **A configurar por quem opera**: no mínimo 6 meses para registros de acesso a aplicações, e não mais do que o necessário |

O que **não** se guarda: senhas em texto (as das caixas ficam com o
servidor de e-mail, e as de migração cifradas), segredos de webhook e
tokens SCIM (derivados de uma raiz, nunca armazenados) e o conteúdo dos
e-mails no control plane.

## 3. Retenção e eliminação (arts. 15 e 16)

O worker da frota apaga periodicamente o que passou do prazo:

- registros de idempotência com mais de `STARMAIL_IDEMPOTENCY_RETENTION_DAYS`;
- e-mails de aviso enviados ou desistidos com mais de
  `STARMAIL_NOTICE_RETENTION_DAYS`;
- eventos de auditoria com mais de `STARMAIL_AUDIT_RETENTION_DAYS`, se
  configurado:
  - com o arquivo de auditoria ligado, só saem do banco os eventos de
    segmentos já verificados contra o bucket. O arquivo os mantém pelo seu
    próprio prazo, e as verificações seguintes continuam conferindo o
    objeto, a assinatura e a cadeia;
  - a trilha continua imutável no banco: atualizações são sempre
    recusadas, e exclusões só são aceitas dentro da própria rotina de
    retenção.

Exclusão de um tenant: o control plane remove as células, os volumes
cifrados e as chaves do tenant (*crypto-shredding*: sem a chave, o volume
não pode ser lido). Os backups seguem a política de retenção de backups.

O que é mantido **depois** do fim do tratamento, e por quê (art. 16):

- a trilha de auditoria, pelo prazo configurado: obrigação legal ou
  regulatória (art. 16, I) e prova em eventual processo (art. 7º, VI);
- os registros de acesso exigidos pelo Marco Civil da Internet (art. 15).

## 4. Direitos dos titulares (arts. 18 e 19)

Titular de dados em e-mail de um tenant → o tenant responde, como
controlador. Ferramentas:

| Direito | Como atender no StarMail |
| --- | --- |
| Confirmação e acesso (art. 18, I e II) | Console, aba Acesso, "Pedido de titular", ou `GET /v1/tenants/{id}/personal-data?address=`: cadastro da caixa, retenções legais, migrações, contatos de segurança e eventos de auditoria sobre o endereço. O relatório é baixado em JSON e cada emissão fica registrada na auditoria (sob um hash do endereço) |
| Cópia dos e-mails (acesso e portabilidade, art. 18, II e V) | O próprio usuário exporta por IMAP ou JMAP, em formato aberto (mensagens RFC 5322). O tenant também pode restaurar de um backup |
| Correção (art. 18, III) | Nome e sobrenome pelo SCIM do provedor de identidade do tenant (`PUT`/`PATCH /scim/v2/tenants/{id}/Users/{id}`). O endereço não se edita: cria-se uma nova caixa e migra-se o conteúdo |
| Eliminação (art. 18, IV e VI) | Excluir a caixa (`DELETE .../mailboxes/{id}`). Retenções legais (*legal hold*) impedem a exclusão enquanto ativas, o que é uma exceção legítima a ser informada ao titular |
| Informação sobre compartilhamento (art. 18, VII) | Lista de suboperadores (seção 7) no aviso de privacidade |

Prazo: a declaração completa deve sair em até **15 dias** a partir do
pedido (art. 19, II). O relatório é imediato.

Titular de dados em que o operador do StarMail é controlador (ex.: um
administrador ou contato de segurança) → o encarregado responde (seção 6).

## 5. Segurança (art. 46) e privacidade desde a concepção (§ 2º)

As medidas técnicas estão detalhadas em
[THREAT_MODEL.md](THREAT_MODEL.md). Em resumo:

- isolamento por tenant: uma instância de servidor de e-mail por
  organização, redes separadas e um guarda de rede que bloqueia a saída;
- cifragem em repouso (LUKS, uma chave por tenant e host) e em trânsito
  (TLS, com certificados fixados entre o edge e as células);
- segredos derivados e nunca armazenados, raiz de derivação rotacionável
  com prazo e aviso aos tenants;
- controle de acesso por papéis, acesso emergencial (*break-glass*)
  auditado e com prazo;
- trilha de auditoria assinada e encadeada, arquivada com Object Lock;
- limites de requisição e alertas.

Privacidade por padrão no webmail: a imagem do StarMail Webmail
(`bulwark/Dockerfile`) já vem com `NO_THIRD_PARTY_TRAFFIC=true`, e o
serviço `webmail` do `compose.control-plane.yml` (perfil `webmail`) mantém
esse valor. Só quem definir `NO_THIRD_PARTY_TRAFFIC=false` liga de novo.
Com o valor padrão ficam desligados:

- a telemetria e a verificação de versão;
- o relay público de push e o diretório de extensões;
- os favicons de remetentes e os links de mapas.

São serviços do projeto Bulwark, fora do Brasil, e desligá-los evita
transferência internacional sem necessidade. Configure também
`LOGIN_PRIVACY_POLICY_URL` com o endereço do aviso de privacidade. No
compose, esse valor vem de `STARMAIL_PRIVACY_POLICY_URL`.

## 6. Encarregado (art. 41)

Configure e publique:

```
STARMAIL_PRIVACY_CONTROLLER=Razão social do operador
STARMAIL_DPO_NAME=Nome do encarregado
STARMAIL_DPO_EMAIL=encarregado@exemplo.com.br
STARMAIL_PRIVACY_POLICY_URL=https://exemplo.com.br/privacidade
```

`GET /privacy` publica esses dados (HTML em português ou JSON) com os
prazos de retenção. Sem `STARMAIL_DPO_EMAIL`, a API avisa no início. Ligue
`/privacy` no rodapé do site e nos termos de uso. A Resolução CD/ANPD nº
18/2024 detalha as atribuições do encarregado.

## 7. Compartilhamento e transferência internacional (art. 33)

Suboperadores típicos, a listar no aviso de privacidade e no contrato:

| Suboperador | Dados | Observação |
| --- | --- | --- |
| Provedor de nuvem ou data center | Tudo | Prefira região no Brasil |
| Armazenamento S3 de backups e do arquivo de auditoria | Backups cifrados, trilha de auditoria | Região e contrato |
| Relay SMTP dos avisos (`STARMAIL_NOTIFY_SMTP_URL`) | Endereços dos contatos de segurança e o texto do aviso | — |
| Provedor de identidade (OIDC) | Identificadores de administradores | — |
| Serviços do projeto Bulwark (push, telemetria, diretório) | Metadados de uso | Desligados com `NO_THIRD_PARTY_TRAFFIC=true` |

Transferência para fora do Brasil só nas hipóteses do art. 33. As
cláusulas-padrão contratuais da Resolução CD/ANPD nº 19/2024 são o caminho
usual com fornecedores estrangeiros.

## 8. Incidentes de segurança (art. 48)

O procedimento está em [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md), seção
"Personal data breach (LGPD)". Pontos centrais:

- comunicar à ANPD e aos titulares afetados, quando o incidente puder
  acarretar risco ou dano relevante, em até **3 dias úteis** a partir do
  conhecimento de que dados pessoais foram afetados (Resolução CD/ANPD
  nº 15/2024);
- como operador, avisar o tenant (controlador) imediatamente, para que ele
  comunique a ANPD e os seus titulares;
- manter o registro do incidente por pelo menos 5 anos.

## 9. Checklist de quem opera

- [ ] Contrato de operador assinado com cada tenant (modelo em `docs/lgpd/`).
- [ ] Aviso de privacidade publicado e ligado em `STARMAIL_PRIVACY_POLICY_URL`.
- [ ] Encarregado indicado e publicado (`STARMAIL_DPO_*`, `GET /privacy`).
- [ ] Retenções revisadas (`STARMAIL_*_RETENTION_DAYS`) e retenção dos logs
      dos contêineres configurada (mínimo de 6 meses para registros de
      acesso, Marco Civil).
- [ ] Webmail sem `NO_THIRD_PARTY_TRAFFIC=false` (o padrão da imagem é
      `true`) e com `LOGIN_PRIVACY_POLICY_URL` definido.
- [ ] Suboperadores listados; região dos dados escolhida; cláusulas de
      transferência, se houver.
- [ ] `python scripts/production-preflight.py .env` sem erros (confere
      controlador, encarregado e aviso de privacidade).
- [ ] Backup cifrado do banco agendado (`scripts/backup-database.sh`) e
      restauração testada; logs enviados a um armazenamento com retenção
      definida (PRODUCTION.md).
- [ ] Procedimento de incidente ensaiado; contatos da ANPD à mão.
- [ ] Este documento e os modelos revisados por advogado.
