# Análise de smishing em Portugal: falsas entregas de encomendas

🇬🇧 [English version](README.md)

**Autor:** Simão Lanhas
**Data da análise:** 30 de dezembro de 2026
**Tipo:** análise passiva de 4 SMS de phishing (smishing) recebidos no meu telemóvel

> ⚠️ **Nota legal e de segurança:** nenhum link foi aberto. Toda a análise foi feita com
> fontes públicas (RDAP/ICANN, VirusTotal, urlscan.io), sem qualquer interação direta
> com os sites dos atacantes. Os links estão "defanged" (`hxxps`, `[.]`) para não
> poderem ser abertos por engano.

---

## 1. Resumo

Entre agosto de 2025 e dezembro de 2026 recebi vários SMS a fingir ser empresas de
entregas (DPD, GLS, MRW). Analisei 4. As conclusões principais:

- **Domínios novíssimos:** os domínios foram usados entre **25 minutos e 2 dias** depois
  de serem registados.
- **Atraso de deteção:** os 2 domínios mais recentes tinham **0/92 deteções** no
  VirusTotal, mesmo depois de um deles já ter sido suspenso. Só o domínio de 2025 tinha
  deteções (9/92).
- **A mesma infraestrutura:** os 3 domínios analisáveis usavam a **Cloudflare**, que
  esconde o IP do servidor real.
- **HTTPS não é sinal de confiança:** o caso 04 tinha um certificado TLS válido, emitido
  no próprio dia do registo do domínio.
- **Um domínio continua ativo** à data da análise (caso 04).

---

## 2. Metodologia

| Passo | Ferramenta | Para quê |
|---|---|---|
| 1 | Capturas de ecrã do SMS | Guardar a prova (dados pessoais tapados) |
| 2 | [lookup.icann.org](https://lookup.icann.org) (RDAP) | Data de registo, registrar e estado do domínio |
| 3 | [VirusTotal](https://www.virustotal.com) | Deteções de antivírus e histórico de Whois/DNS |
| 4 | [urlscan.io](https://urlscan.io) | IP, certificado, redirecionamentos e reputação, sem visitar o site |
| 5 | `whois` e `dig` (Kali Linux, numa máquina virtual) | Confirmar os registos e o estado atual de DNS pela linha de comandos |

**Regras seguidas:** não abrir links, não interagir com os sites, não introduzir dados,
não contactar os atacantes.

---

## 3. Visão geral dos casos

| Caso | SMS recebido (UTC) | Remetente | Marca imitada | Domínio | Idade do domínio no SMS | VirusTotal | Estado (30/12/2026) |
|---|---|---|---|---|---|---|---|
| 01 | 2025-08-04 13:56 | `pacote` | DPD | `xoppi[.]vip` | **~2h30** | 9/92 | Apagado |
| 02 | 2026-05-07 11:46 | `POST_INFO` | Nenhuma (genérico) | `ln[.]run` (encurtador) | — | — | Inconclusivo |
| 03 | 2026-12-08 12:05 | `ANSR` | MRW | `mrw-ps[.]top` | **25 min** | 0/92 | Suspenso (`clientHold`) |
| 04 | 2026-12-16 13:11 | `CEXPRESSO` | GLS / CTT Expresso | `sianre[.]top` | **~2 dias** | 0/92 | **Ativo** |

---

## 4. Análise de cada caso

### Caso 01: DPD (`xoppi[.]vip`)

![Caso 01](caso-01/sms.jpg)

> "Devido a morada incorreta, nao foi possivel entregar o seu DPD Expresso. Por favor,
> hxxps://dpd[.]xoppi[.]vip/pt para que possamos reenviar."

- **Registo:** 2025-08-04 11:22 UTC (dados do Whois no VirusTotal). O SMS chegou cerca de
  **2h30 depois**.
- **Registrar:** Dominet (HK) Limited
- **Nameservers (últimos registos DNS):** Cloudflare
- **Estado:** `clientHold`, depois `redemptionPeriod` e `pendingDelete`. O domínio foi
  suspenso e depois apagado; já não aparece no RDAP da ICANN.
- **VirusTotal:** 9/92 (BitDefender, Fortinet, Sophos, G-Data, Webroot, entre outros:
  "Phishing").
- **Truque:** o nome da marca está no **subdomínio** (`dpd.`); o domínio real é `xoppi.vip`.

### Caso 02: genérico (`ln[.]run`)

![Caso 02](caso-02/sms.jpg)

> "Entrega nao concluida por erro nas informacoes de endereco. Verifique e corrija agora.
> hxxps://ln[.]run/5-MXH"

- **Truque:** um **encurtador de links** (serviço legítimo) para esconder o destino real.
  Pesquisar `ln.run` no RDAP mostraria o encurtador, não o atacante.
- **urlscan.io (30/12/2026):** o link redireciona hoje (HTTP 301) para uma página de
  artigos de finanças num domínio com 2 anos.
- **Conclusão: inconclusivo.** Não é possível saber para onde o link apontava em maio de
  2026: o destino de um link encurtado pode ser alterado ou desativado a qualquer momento.
  O domínio de destino atual **não** é acusado de phishing neste relatório.

### Caso 03: MRW (`mrw-ps[.]top`)

![Caso 03](caso-03/sms.jpg)

> "Nao foi possivel entregar a sua encomenda. Consulte as opcoes disponiveis para uma nova
> entrega. hxxps://mrw-ps[.]top/pt"

- **Registo:** 2026-12-08 11:40 UTC. O SMS chegou às 12:05 UTC: **25 minutos depois**.
- **Registrar:** NameSilo, LLC (dados do dono escondidos por um serviço de privacidade).
- **Nameservers:** Cloudflare
- **Estado:** `clientHold` (suspenso). Última atualização a 2026-12-23, o que sugere que
  esteve ativo cerca de 15 dias.
- **VirusTotal:** 0/92, com as etiquetas "newly registered websites" e "dga".
- **Incoerência:** o remetente diz `ANSR` (a Autoridade Nacional de Segurança Rodoviária),
  mas a mensagem e o link são de uma transportadora (MRW).

### Caso 04: GLS / CTT Expresso (`sianre[.]top`)

![Caso 04](caso-04/sms.jpg)

> "A entrega foi suspensa: Como o seu pedido nao tem numero de porta, atualize-o o mais
> rapidamente possivel. hxxps://gls-group[.]sianre[.]top/pt"

- **Registo:** 2026-12-14 17:15 UTC. O SMS chegou cerca de **2 dias depois**.
- **Registrar:** Global Asset Domains Inc. Os dados do dono estão escondidos (a cidade
  indicada no registo não é considerada fiável, porque estes dados são muitas vezes falsos).
- **Nameservers:** Cloudflare
- **VirusTotal (após nova análise a 30/12/2026):** 0/92 como malicioso. Fortinet e Sophos
  marcam-no como "Spam" e SOCRadar como "Suspicious". A Netcraft identificou-o como
  domínio criado para imitar a GLS.
- **urlscan.io (scan de 2026-12-17):**
  - IP 172.67.134.39 (Cloudflare, AS13335)
  - **Certificado TLS emitido a 2026-12-14** (o dia do registo), válido 3 meses
  - Redirecionamento HTTP 307 de `http` para `https`
  - **Google Safe Browsing: Malicious**
  - Sem captura de ecrã. Uma explicação possível é o *cloaking*: muitos kits de phishing
    só mostram a página falsa a telemóveis com IP do país-alvo.
- **urlscan.io (novo scan, 2026-12-30, a partir de Portugal):** também sem captura de ecrã.
  O servidor responde (1 pedido, ~180 kB transferidos), mas a página não aparece. Por isso
  o país, sozinho, não explica a falta de captura. O filtro por tipo de dispositivo
  (telemóvel) não foi testado.
- **Estado:** **ativo** (o subdomínio `gls-group.sianre.top` ainda responde com 2 IPs a
  30/12/2026, confirmado com `dig`; ver abaixo).
- **Truque:** a marca está no subdomínio (`gls-group.`) e o remetente diz "CEXPRESSO",
  outra marca.

### Verificação pela linha de comandos (Kali Linux)

Consultas feitas a 2026-12-30, cerca das 15:10 UTC. Só consultam servidores de DNS e de
registo, sem contacto com o servidor dos atacantes.

**Caso 04: o subdomínio do phishing continua ativo**

```
$ dig gls-group.sianre.top
;; ->>HEADER<<- opcode: QUERY, status: NOERROR
;; ANSWER SECTION:
gls-group.sianre.top.   300   IN   A   104.21.6.14
gls-group.sianre.top.   300   IN   A   172.67.134.39
```

- Os 2 IPs são da Cloudflare (os mesmos do urlscan.io).
- TTL de 300 segundos: com um TTL curto, uma mudança de servidor chega a todos em minutos.
- Já o domínio principal (`dig sianre.top`) responde `NOERROR` com 0 respostas: o nome
  existe, mas não tem IP. A página falsa está só no subdomínio.

```
$ dig NS sianre.top
sianre.top.   3569   IN   NS   lovisa.ns.cloudflare.com.
sianre.top.   3569   IN   NS   rohin.ns.cloudflare.com.
```

**Caso 03: o domínio suspenso já não existe no DNS**

```
$ dig mrw-ps.top
;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN
;; AUTHORITY SECTION:
top.   3600   IN   SOA   a.zdnscloud.com. td_dns_gtld.knet.cn. ...
```

- Quem responde é o servidor da extensão `.top`, não a Cloudflare. Com o `clientHold`, o
  domínio foi retirado da zona do TLD, por isso a resolução pára nesse nível.

---

## 5. Padrões encontrados

1. **O mesmo tema:** todos falam de uma encomenda que não foi entregue por um erro na
   morada.
2. **Urgência:** "o mais rapidamente possível", "corrija agora".
3. **Remetentes falsos e incoerentes:** nomes alfanuméricos (`pacote`, `POST_INFO`, `ANSR`,
   `CEXPRESSO`) que nem sempre batem certo com a marca do link.
4. **Sem acentos:** em todas as mensagens. Uma explicação possível: a maioria dos acentos
   portugueses (ã, õ, á, ê...) não existe no alfabeto GSM-7 dos SMS. Com eles, a mensagem
   passa para UCS-2 e o limite desce de 160 para 70 caracteres.
5. **Extensões baratas** (`.top`, `.vip`) e a **marca no subdomínio** ou no nome do domínio.
6. **Todos os links acabam em `/pt`:** sugere um kit de phishing usado em vários países,
   em que o caminho escolhe a língua.
7. **Domínios usados logo após o registo** (de 25 minutos a 2 dias).
8. **Cloudflare** em todos os domínios analisáveis.

---

## 6. Indicadores de ataque (IOCs)

```
# Domínios
xoppi[.]vip
mrw-ps[.]top
sianre[.]top

# URLs
hxxps://dpd[.]xoppi[.]vip/pt
hxxps://ln[.]run/5-MXH
hxxps://mrw-ps[.]top/pt
hxxps://gls-group[.]sianre[.]top/pt

# Remetentes de SMS
pacote | POST_INFO | ANSR | CEXPRESSO
```

O IP 172.67.134.39 não foi incluído como IOC: pertence à Cloudflare e é partilhado por
milhares de sites legítimos.

---

## 7. Conclusões

- **Os antivírus chegam tarde.** Os atacantes registam domínios novos e usam-nos de
  imediato. Quando as listas de bloqueio os apanham, a campanha já mudou de domínio.
- **Uma só fonte não chega.** O caso 04 tinha 0/92 no VirusTotal, mas a Google Safe
  Browsing já o marcava como malicioso.
- **A idade do domínio é dos melhores sinais.** Um domínio com menos de 30 dias a pedir
  dados de entrega deve ser tratado como suspeito.
- **O cadeado 🔒 (HTTPS) não prova nada sobre a honestidade do site:** o certificado só
  encripta a ligação.

---

## 8. Recomendações

**Para utilizadores:**
- Nunca carregar em links de SMS de entregas. Ir diretamente ao site oficial ou à app da
  transportadora.
- Ler o domínio da direita para a esquerda: o que conta é o que está antes de `.top`,
  `.com`, etc., não o que vem no início.

**Para equipas de defesa (SOC):**
- Bloquear ou alertar para domínios registados há menos de 30 dias (filtros de DNS).
- Cruzar várias fontes de reputação (VirusTotal, Google Safe Browsing, urlscan.io).
- Denunciar ao registrar (contacto de abuse) e ao CERT.PT.

---

## 9. Limitações

- Sem conta, o urlscan.io só mostra os últimos 30 dias de análises: não houve resultados
  para `xoppi.vip` nem para `mrw-ps.top`.
- A página falsa do caso 04 não foi capturada, nem num scan feito a partir de Portugal
  (possível *cloaking* por tipo de dispositivo, não confirmado).
- O destino original do caso 02 não pôde ser determinado.
- Os dados de registo dos domínios estão escondidos ou podem ser falsos: não foi
  identificada a origem dos atacantes.

---

## 10. Denúncia

| Domínio | Para quem | Estado |
|---|---|---|
| `sianre[.]top` | Registrar (complaint@gadomains.com) e CERT.PT (cert@cert.pt) | A fazer |

---

## 11. Mapeamento MITRE ATT&CK

- **T1660: Phishing** (matriz Mobile): envio de mensagens para levar a vítima a um site
  malicioso.
