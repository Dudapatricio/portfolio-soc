# Relatório de incidente (simulado): roubo de credenciais via Windows Credential Editor

**Data da análise:** 08/12/2026
**Analista:** Maria Eduarda
**Natureza:** incidente **simulado**. Os logs vêm de um teste de laboratório (Atomic Red Team, técnica T1003.001), publicado no repositório `attack_data` da Splunk. Não se trata de um ataque real.
**Ferramenta de análise:** Splunk Enterprise (licença Free)
**Fonte dos dados:** `windows-sysmon.log` (Sysmon, EventIDs 1, 5, 8, 10, 11 e 13)

## 1. Resumo executivo

Em 03/11/2020, entre 15:52:58 e 15:52:59 (UTC), a conta `ATTACKRANGE\Administrator` executou o Windows Credential Editor (WCE) no host `win-dc-807.attackrange.local`. A ferramenta criou um serviço (`WCESERVICE`), foi reiniciada como `NT AUTHORITY\SYSTEM` e acessou e injetou threads no processo `lsass.exe`, comportamento compatível com extração de credenciais da memória. Toda a atividade durou menos de 1 segundo. No VirusTotal, 55 de 72 antivírus detectam o arquivo.

## 2. Escopo

| Item | Valor |
|---|---|
| Host | `win-dc-807.attackrange.local` |
| Contas | `ATTACKRANGE\Administrator`, `NT AUTHORITY\SYSTEM` |
| Período (UTC) | 2020-11-03 15:52:58.587 a 15:52:59.262 |
| Processo alvo | `C:\Windows\System32\lsass.exe` |

## 3. Linha do tempo (UTC, 03/11/2020)

| Hora | Evento | Sysmon |
|---|---|---|
| 15:52:58.587 | Arquivo criado: `C:\Users\ADMINI~1\AppData\Local\Temp\644c305e-30f4-470b-b616-d924c3206d1d.exe` | 11 |
| 15:52:58.596 | Processo criado (cópia da pasta Temp) pela conta Administrator. Pai: `C:\AtomicRedTeam\atomics\T1003.001\bin\wce.exe`. Linha de comando: `wce.exe -o C:\Users\ADMINI~1\AppData\Local\Temp\wce-output.txt` | 1 |
| 15:52:58.596 a 15:52:59.244 | 47 eventos de acesso a processo relacionados ao executável. Em 38 deles, o executável é a origem e o `lsass.exe` é o alvo (permissão `0x1fffff`) | 10 |
| 15:52:58.621 | Chave de registro criada: `HKLM\System\CurrentControlSet\Services\WCESERVICE\ImagePath` | 13 |
| 15:52:58.624 | `services.exe` inicia o executável da pasta Temp como `NT AUTHORITY\SYSTEM`, com o parâmetro `-S` | 1 |
| 15:52:58.629 | Arquivo criado: `C:\Windows\Temp\wceaux.dll` | 11 |
| 15:52:58.632 a 15:52:59.244 | 37 threads remotas criadas dentro do `lsass.exe` | 8 |
| 15:52:59.262 | Processo encerrado | 5 |

![Linha do tempo por tipo de evento](05-linha-do-tempo.png)

## 4. Análise

- O executável da pasta Temp tem nome de GUID, mas a linha de comando e os nomes `wce.exe`, `wceaux.dll` e `WCESERVICE` indicam o Windows Credential Editor.
- A permissão `0x1fffff` representa acesso total ao processo. Combinada com threads remotas dentro do `lsass.exe`, é um padrão de ferramentas de extração de credenciais.
- A criação do serviço `WCESERVICE` e a execução por `services.exe` explicam a passagem da conta Administrator para `NT AUTHORITY\SYSTEM`.
- Outros processos também acessam o `lsass.exe` no mesmo log (por exemplo `procdump64.exe`, `Outflank-Dumpert.exe`, `taskmgr.exe` e `rundll32.exe`). Os caminhos mostram que são outros testes do mesmo conjunto de dados, e este relatório trata apenas do WCE.
- Comandos PowerShell com `-EncodedCommand` e o processo `winrshost.exe` aparecem no log. São consistentes com automação do laboratório (hipótese, não confirmada) e não são tratados como atividade maliciosa neste relatório.

**Limitações:**
- Os logs não mostram se as credenciais extraídas foram usadas ou exfiltradas.
- O conteúdo de `wce-output.txt` não está disponível.
- O log é um recorte do ambiente. Não há dados de rede nem de outros hosts.

 ![Processos que acessam o LSASS](01-acessos-lsass.png)

![Criação do processo](02-criacao-processo.png)

![Threads remotas no LSASS](03-threads-remotas.png)

![Arquivos criados e registro alterado](04-arquivos-registro.png)

## 5. Indicadores de comprometimento (IOCs)

| Tipo | Valor |
|---|---|
| Arquivo | `C:\Users\ADMINI~1\AppData\Local\Temp\644c305e-30f4-470b-b616-d924c3206d1d.exe` |
| MD5 | `605560ca0624aabf9f53675257b9be21` |
| SHA256 | `7234c8f98b87593641bbdb594e34c94b9436986c4fb70e7da5bcecff147d14c3` |
| Arquivo | `C:\Windows\Temp\wceaux.dll` |
| Arquivo | `C:\AtomicRedTeam\atomics\T1003.001\bin\wce.exe` |
| Arquivo de saída | `C:\Users\ADMINI~1\AppData\Local\Temp\wce-output.txt` |
| Serviço / registro | `WCESERVICE` |

**VirusTotal:** 55 de 72 detecções. Os sandboxes Zenbox (MALWARE EVADER), Lastline (MALWARE) e CAPE (MALWARE) classificam o arquivo como malicioso. Página: https://www.virustotal.com/gui/file/7234c8f98b87593641bbdb594e34c94b9436986c4fb70e7da5bcecff147d14c3

## 6. Técnicas MITRE ATT&CK

### Observadas nos logs do Splunk

| ID | Técnica | Evidência |
|---|---|---|
| T1003.001 | OS Credential Dumping: LSASS Memory | 38 acessos ao `lsass.exe` com `0x1fffff` |
| T1543.003 | Create or Modify System Process: Windows Service | Chave `WCESERVICE` |
| T1569.002 | System Services: Service Execution | `services.exe` inicia o executável |
| T1055 | Process Injection | 37 threads remotas no `lsass.exe` |
| T1112 | Modify Registry | Alteração em `WCESERVICE\ImagePath` |

### Reportadas pelo sandbox do VirusTotal (não vistas nos logs)

Masquerading, Access Token Manipulation, Virtualization/Sandbox Evasion, Application Layer Protocol e várias técnicas de Discovery, entre outras. Foram observadas na execução em ambiente de teste e **não** fazem parte da evidência deste incidente.

## 7. Impacto

Em um ambiente real, as credenciais armazenadas na memória do LSASS (incluindo as da conta Administrator) estariam expostas, o que permitiria movimento lateral.

## 8. Ações recomendadas

1. Isolar o host e redefinir as credenciais de todas as contas com sessão ativa nele.
2. Bloquear o hash e remover os arquivos e o serviço `WCESERVICE`.
3. Ativar a proteção do LSASS (LSA Protection) e o Credential Guard.
4. Criar alerta para Sysmon EventID 10 com alvo `lsass.exe` vindo de processos fora de `C:\Windows\System32`.
5. Criar alerta para criação de serviços por contas administrativas.

## 9. Consultas SPL utilizadas

Tipos de evento ligados ao executável:
```
index=main 644c305e | rex "<EventID>(?<eid>\d+)</EventID>" | stats count by eid
```

Quem acessa o LSASS:
```
index=main lsass | rex "Name='SourceImage'>(?<origem>[^<]+)" | rex "Name='TargetImage'>(?<alvo>[^<]+)" | rex "Name='GrantedAccess'>(?<acesso>[^<]+)" | where like(alvo,"%lsass.exe") | stats count by origem, acesso | sort -count
```

Criação do processo (pai, usuário, comando e hash):
```
index=main 644c305e | rex "<EventID>(?<eid>\d+)</EventID>" | search eid=1 | rex "SystemTime='(?<hora>[^']+)'" | rex "Name='Image'>(?<img>[^<]+)" | rex "Name='ParentImage'>(?<pai>[^<]+)" | rex "Name='User'>(?<usuario>[^<]+)" | rex "Name='CommandLine'>(?<cmd>[^<]+)" | rex "Name='Hashes'>(?<hashes>[^<]+)" | table hora, img, pai, usuario, cmd, hashes
```

Threads remotas (EventID 8):
```
index=main 644c305e | rex "<EventID>(?<eid>\d+)</EventID>" | search eid=8 | rex "Name='SourceImage'>(?<origem>[^<]+)" | rex "Name='TargetImage'>(?<alvo>[^<]+)" | stats count by origem, alvo
```

Arquivos criados e registro alterado:
```
index=main 644c305e | rex "<EventID>(?<eid>\d+)</EventID>" | search eid=11 OR eid=13 | rex "SystemTime='(?<hora>[^']+)'" | rex "Name='TargetFilename'>(?<arquivo>[^<]+)" | rex "Name='TargetObject'>(?<chave>[^<]+)" | table hora, eid, arquivo, chave | sort hora
```

Linha do tempo por tipo de evento:
```
index=main 644c305e | rex "<EventID>(?<eid>\d+)</EventID>" | rex "SystemTime='(?<hora>[^']+)'" | eval evento=case(eid=1,"Processo criado",eid=5,"Processo encerrado",eid=8,"Thread remota",eid=10,"Acesso a processo",eid=11,"Arquivo criado",eid=13,"Registro alterado") | stats min(hora) as primeira, max(hora) as ultima, count by evento | sort primeira
```
