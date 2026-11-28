# SDzap: mensageria distribuída com cluster de supernós

SDzap é uma mensageria P2P inspirada no WhatsApp. Os usuários trocam mensagens diretamente entre si, por TCP, e os **supernós** cuidam só da gerência: quem está online, onde está e quais são as suas chaves públicas.

Este repositório reúne duas versões do sistema e a avaliação experimental que as compara:

| Pasta | Conteúdo |
|---|---|
| [`original/`](original/) | Código base do SDzap, com **um único supernó**. Usado como referência nos experimentos. |
| [`sdzap_melhorado/`](sdzap_melhorado/) | Versão proposta, com **cluster de supernós**, autenticação, criptografia de ponta a ponta e mensagens offline replicadas. Inclui também os testes, os experimentos e os resultados. |

## O que a versão proposta acrescenta

- **Escalabilidade:** os usuários são distribuídos entre os supernós por hash consistente, com 128 nós virtuais por supernó.
- **Alta disponibilidade:** quando um supernó não responde, o peer passa para o próximo e evita o que falhou por 10 s.
- **Tolerância a falhas:**
  - os supernós trocam heartbeats entre si;
  - quando um supernó cai, os que estão ativos passam a vigiar os usuários dele;
  - um supernó que volta pede o estado aos outros (anti-entropia).
- **Comunicação síncrona e assíncrona:** se o destinatário está online, a mensagem vai direto por TCP. Se está offline, ela fica guardada cifrada nos supernós e é entregue quando ele entrar.
- **Autenticação:** toda requisição é assinada com Ed25519. A senha só abre as chaves no próprio computador e nunca é enviada pela rede.
- **Criptografia de ponta a ponta:** X25519 + HKDF-SHA256 + AES-256-GCM. Os supernós guardam apenas texto cifrado.
- **Persistência distribuída:** cada supernó tem o seu próprio SQLite, e as réplicas têm versão (último escritor vence). Não há banco central.

## Principais resultados

Os números abaixo são médias de 3 repetições. Os CSVs completos estão em [`sdzap_melhorado/resultados/`](sdzap_melhorado/resultados/).

| Cenário | Original (1 supernó) | Proposta (3 supernós) |
|---|---|---|
| Supernó travado por 10 s | 0% de respostas, e o serviço não volta no Windows | 100% de respostas |
| 50 mensagens para usuário offline | 0 entregues | 50 entregues, mesmo com o supernó que as guardou derrubado |
| Supernó que reinicia após perder alterações | — | converge em 0,28 s |
| Vazão com 100 usuários | 3.354 op/s | 4.352 op/s |
| Custo com o sistema ocioso | — | ~1 pacote/s por supernó, CPU ~0% |

## Como executar

São necessários Python 3.10+ e as dependências do `requirements.txt`:

```bash
python -m pip install -r requirements.txt
```

Para subir três supernós e os peers, cada comando num terminal, dentro de `sdzap_melhorado/`:

```bash
python supernode.py --node-id sn1 --port 5000 --db sn1.db --cluster sn2=127.0.0.1:5001,sn3=127.0.0.1:5002
python supernode.py --node-id sn2 --port 5001 --db sn2.db --cluster sn1=127.0.0.1:5000,sn3=127.0.0.1:5002
python supernode.py --node-id sn3 --port 5002 --db sn3.db --cluster sn1=127.0.0.1:5000,sn2=127.0.0.1:5001
python peer.py --supernodes sn1=127.0.0.1:5000,sn2=127.0.0.1:5001,sn3=127.0.0.1:5002
```

Para rodar os testes e os experimentos:

```bash
cd sdzap_melhorado
python -m unittest -v test_cluster   # 27 testes
python experimentos.py todos         # E1–E6; grava resultados/*.csv
python gerar_dados.py                # tabelas e gráficos do artigo (requer ../artigo_overleaf)
```

Mais detalhes, incluindo as limitações conhecidas, estão em [`sdzap_melhorado/README.md`](sdzap_melhorado/README.md).

## Autores

Quele da Silva Andrade, Ricardo Teixeira dos Santos, Maria Eduarda Lima Santos, Laís Cardoso de Medeiros e Jeovane dos Santos Santos.

Engenharia de Computação, Centro de Ciências Exatas e Tecnológicas (CETEC), Universidade Federal do Recôncavo da Bahia (UFRB).

O código em `original/` é o código base do SDzap, fornecido na disciplina de Sistemas Distribuídos da UFRB.
