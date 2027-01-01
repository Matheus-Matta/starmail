# Modelo: cláusulas de tratamento de dados pessoais (operador)

> **Modelo para revisão jurídica.** Adapte ao contrato de prestação de
> serviços com cada cliente. Os trechos entre colchetes são a preencher.
> Não é parecer jurídico.

**Partes.** [CLIENTE], inscrito no CNPJ [ ], doravante "Controlador", e
[OPERADORA], inscrita no CNPJ [ ], doravante "Operadora", que presta o
serviço de e-mail StarMail.

## 1. Objeto e papéis

1.1. No serviço de e-mail, o Controlador decide sobre o tratamento dos
dados pessoais contidos nas caixas de e-mail, contatos e calendários, e
nos cadastros dos seus usuários. A Operadora os trata em nome do
Controlador (Lei nº 13.709/2018, art. 5º, VI e VII, e art. 39).

1.2. A Operadora é controladora apenas dos dados necessários à
administração do contrato e da plataforma: contas de administração,
contatos de segurança, faturamento e registros de segurança e de acesso.

## 2. Instruções

2.1. A Operadora trata os dados somente para prestar o serviço contratado
e conforme as instruções documentadas do Controlador. Este contrato, as
configurações feitas pelo Controlador no console e as chamadas à API são
essas instruções.

2.2. A Operadora informará o Controlador se considerar que uma instrução
viola a legislação.

## 3. Confidencialidade e pessoal

3.1. Só tem acesso aos dados o pessoal da Operadora que precisa dele para
prestar o serviço, obrigado a sigilo. O acesso emergencial (*break-glass*)
é concedido por prazo, justificado e registrado na trilha de auditoria,
visível ao Controlador.

## 4. Segurança (art. 46)

4.1. A Operadora mantém as medidas técnicas e administrativas descritas no
Anexo I, entre elas:

- isolamento por cliente (instância própria do servidor de e-mail);
- cifragem em repouso com chave por cliente, e em trânsito;
- controle de acesso por papéis;
- trilha de auditoria assinada e arquivada de forma imutável;
- backups cifrados.

## 5. Suboperadores

5.1. O Controlador autoriza os suboperadores listados no Anexo II. A
Operadora avisará com [30] dias de antecedência sobre a inclusão ou a
troca de um suboperador, e o Controlador poderá se opor por motivo
razoável.

5.2. A Operadora impõe aos suboperadores obrigações de proteção de dados
equivalentes às deste contrato e responde por eles.

## 6. Transferência internacional

6.1. Os dados são armazenados em [região/país]. Transferências para fora
do Brasil só ocorrem nas hipóteses do art. 33 da LGPD, com as
cláusulas-padrão contratuais aprovadas pela ANPD (Resolução CD/ANPD nº
19/2024) quando aplicável.

## 7. Direitos dos titulares

7.1. A Operadora oferece ao Controlador meios para atender aos pedidos
dos titulares (arts. 18 e 19):

- relatório dos dados de um endereço no console ("Pedido de titular");
- exportação das mensagens por IMAP/JMAP;
- correção de cadastro por SCIM;
- exclusão de caixas.

7.2. Pedidos recebidos diretamente pela Operadora serão encaminhados ao
Controlador em até [2] dias úteis, sem resposta de mérito pela Operadora.

## 8. Incidentes de segurança

8.1. A Operadora comunicará ao Controlador, sem demora injustificada e em
até [24 horas] do conhecimento, qualquer incidente que afete dados
pessoais do Controlador, com as informações disponíveis:

- a natureza do incidente;
- os dados e os titulares afetados;
- as medidas tomadas e os riscos.

8.2. O aviso permite ao Controlador comunicar a ANPD e os titulares no
prazo da Resolução CD/ANPD nº 15/2024 (3 dias úteis). A Operadora
colaborará com essa comunicação.

## 9. Auditoria

9.1. A Operadora disponibiliza ao Controlador a trilha de auditoria do seu
tenant (exportação assinada) e, mediante pedido razoável, as informações
necessárias para demonstrar o cumprimento deste contrato.

## 10. Término

10.1. Ao fim do contrato, o Controlador pode exportar os seus dados por
[30] dias. Depois disso, a Operadora exclui o tenant, o que apaga as
células, os volumes cifrados e as chaves (*crypto-shredding*). Os backups
expiram conforme a política de retenção em até [ ] dias.

10.2. A Operadora pode manter, pelo prazo legal, a trilha de auditoria e
os registros de acesso exigidos por lei (LGPD, art. 16, I; Marco Civil da
Internet, art. 15).

## 11. Responsabilidade

11.1. Cada parte responde pelos danos que causar por violação da LGPD,
nos termos dos arts. 42 a 45.

---

**Anexo I, medidas de segurança:** referência ao `THREAT_MODEL.md` e ao
`LGPD.md` da versão em uso, resumidos para o cliente.

**Anexo II, suboperadores:**

| Suboperador | Finalidade | Dados | Localização |
| --- | --- | --- | --- |
| [Provedor de nuvem] | Hospedagem | Todos | [ ] |
| [Armazenamento S3] | Backups e arquivo de auditoria | Backups cifrados, auditoria | [ ] |
| [Relay SMTP] | Avisos de segurança | Contatos de segurança | [ ] |
