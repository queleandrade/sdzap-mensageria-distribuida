#!/usr/bin/env python3
"""
gerar_dados.py: transforma os CSVs de resultados/ nas tabelas, macros e
dados de gráfico que o artigo (../artigo_overleaf) usa.

    python gerar_dados.py

Escreve em ../artigo_overleaf/figuras/:
  dados.tex            macros com os números citados no texto
  tab_e2.tex, tab_e3.tex, tab_e4e5.tex, tab_e6.tex   tabelas
  e2.dat, e3.dat       dados dos gráficos (pgfplots)
Todos os valores são médias das repetições.
"""
import csv
import json
import os
import statistics
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, "resultados")
OUT = os.path.join(os.path.dirname(HERE), "artigo_overleaf", "figuras")
NAME = {"original": "Original (1 supernó)", "multi": "Proposta (3 supernós)"}


def rows(name):
    with open(os.path.join(RES, name), encoding="utf-8") as f:
        return list(csv.DictReader(f))


def mean(values):
    values = [float(v) for v in values]
    return statistics.fmean(values) if values else 0.0


def sd(values):
    values = [float(v) for v in values]
    return statistics.stdev(values) if len(values) > 1 else 0.0


def br(x, digits=1):
    """Número no formato brasileiro, com separador de milhar."""
    text = f"{x:,.{digits}f}"
    return text.replace(",", "X").replace(".", ",").replace("X", ".")


def pm(values, digits=1):
    """Média ± desvio padrão entre as repetições, no formato brasileiro (LaTeX)."""
    values = [float(v) for v in values]
    return f"{br(mean(values), digits)} $\\pm$ {br(sd(values), digits)}"


def group(data, *keys):
    out = defaultdict(list)
    for r in data:
        out[tuple(r[k] for k in keys)].append(r)
    return out


def main():
    os.makedirs(OUT, exist_ok=True)
    macros = {}
    with open(os.path.join(RES, "meta_todos.json"), encoding="utf-8") as f:
        macros["pyversion"] = json.load(f)["python"]

    # ---- E1 -------------------------------------------------------------------
    e1 = group(rows("e1_ocioso.csv"), "version")
    for v, tag in (("original", "Orig"), ("multi", "Multi")):
        macros[f"EumPkt{tag}"] = br(mean(r["packets_per_s_per_node"] for r in e1[(v,)]), 2)
        macros[f"EumCpu{tag}"] = br(mean(r["server_cpu_pct_per_node"] for r in e1[(v,)]), 2)
        macros[f"EumRss{tag}"] = br(mean(r["server_rss_mb"] for r in e1[(v,)]), 1)
    macros["EumPktMultiNum"] = f'{mean(r["packets_per_s_per_node"] for r in e1[("multi",)]):.2f}'

    # ---- E2 -------------------------------------------------------------------
    e2 = group(rows("e2_desempenho.csv"), "version", "users", "operation")
    users = sorted({int(k[1]) for k in e2})
    lines = ["\\begin{tabular}{@{}llrrrrrr@{}}", "\\toprule",
             "Versão & Operação & Usuários & Sucesso (\\%) & Média (ms) & Mediana (ms) & P95 (ms) & Vazão (op/s) \\\\",
             "\\midrule"]
    dat = ["users origLIST origLOOKUP multiLIST multiLOOKUP origTHR multiTHR origCPU multiCPU"]
    for v in ("original", "multi"):
        for op in ("LIST_USERS", "LOOKUP"):
            for u in users:
                g = e2[(v, str(u), op)]
                lines.append(f"{NAME[v].split(' (')[0]} & \\texttt{{{op.replace('_', chr(92) + '_')}}} & {u} & "
                             f"{br(mean(r['success_rate_pct'] for r in g), 1)} & "
                             f"{pm([r['latency_avg_ms'] for r in g], 2)} & "
                             f"{br(mean(r['latency_median_ms'] for r in g), 2)} & "
                             f"{br(mean(r['latency_p95_ms'] for r in g), 2)} & "
                             f"{pm([r['throughput_total_ops_s'] for r in g], 0)} \\\\")
        if v == "original":
            lines.append("\\midrule")
    lines += ["\\bottomrule", "\\end{tabular}"]
    write("tab_e2.tex", lines)
    for u in users:
        get = lambda v, op, col: mean(r[col] for r in e2[(v, str(u), op)])
        dat.append(" ".join(f"{x:.4f}" for x in (
            u, get("original", "LIST_USERS", "latency_avg_ms"), get("original", "LOOKUP", "latency_avg_ms"),
            get("multi", "LIST_USERS", "latency_avg_ms"), get("multi", "LOOKUP", "latency_avg_ms"),
            get("original", "LOOKUP", "throughput_total_ops_s"), get("multi", "LOOKUP", "throughput_total_ops_s"),
            get("original", "LOOKUP", "server_cpu_s"), get("multi", "LOOKUP", "server_cpu_s"))))
    write("e2.dat", dat)
    for v, tag in (("original", "Orig"), ("multi", "Multi")):
        for u in users:
            g = e2[(v, str(u), "LOOKUP")] + e2[(v, str(u), "LIST_USERS")]
            macros[f"EdoisLat{tag}{num(u)}"] = br(mean(r["latency_avg_ms"] for r in g), 2)
            macros[f"EdoisThr{tag}{num(u)}"] = br(mean(r["throughput_total_ops_s"] for r in e2[(v, str(u), "LOOKUP")]), 0)
            macros[f"EdoisSuc{tag}{num(u)}"] = br(mean(r["success_rate_pct"] for r in g), 1)

    # ---- E3 -------------------------------------------------------------------
    summary = group(rows("e3_travamento_resumo.csv"), "version", "phase", "group")
    lines = ["\\begin{tabular}{@{}llrrrrr@{}}", "\\toprule",
             "Versão & Fase & Requisições & Sucesso (\\%) & Vazão (op/s) & Mediana (ms) & P95 (ms) \\\\",
             "\\midrule"]
    for v in ("original", "multi"):
        for phase, label in (("antes", "antes (0--10 s)"), ("travado", "travado (10--20 s)"),
                             ("depois", "depois (20--30 s)")):
            g = summary[(v, phase, "todos")]
            ok = mean(r['successes'] for r in g) > 0
            lines.append(f"{NAME[v].split(' (')[0]} & {label} & {br(mean(r['requests'] for r in g), 0)} & "
                         f"{br(mean(r['success_rate_pct'] for r in g), 1)} & "
                         f"{pm([r['throughput_ok_s'] for r in g], 0)} & "
                         f"{br(mean(r['latency_median_ms'] for r in g), 2) if ok else '--'} & "
                         f"{br(mean(r['latency_p95_ms'] for r in g), 1) if ok else '--'} \\\\")
            macros[f"EtresSuc{tag_of(v)}{phase.capitalize()}"] = br(mean(r["success_rate_pct"] for r in g), 1)
            macros[f"EtresThr{tag_of(v)}{phase.capitalize()}"] = br(mean(r["throughput_ok_s"] for r in g), 0)
            macros[f"EtresMed{tag_of(v)}{phase.capitalize()}"] = br(mean(r["latency_median_ms"] for r in g), 2)
            macros[f"EtresPnf{tag_of(v)}{phase.capitalize()}"] = br(mean(r["latency_p95_ms"] for r in g), 1)
        if v == "original":
            lines.append("\\midrule")
    lines += ["\\bottomrule", "\\end{tabular}"]
    write("tab_e3.tex", lines)
    for v in ("multi",):
        for phase in ("travado",):
            for grp, tag in (("dono_travado", "Dono"), ("dono_outro", "Outro")):
                g = summary[(v, phase, grp)]
                macros[f"EtresSuc{tag}"] = br(mean(r["success_rate_pct"] for r in g), 1)
                macros[f"EtresMed{tag}"] = br(mean(r["latency_median_ms"] for r in g), 2)
    timeline = group(rows("e3_travamento_linha_do_tempo.csv"), "version", "second")
    seconds = sorted({int(k[1]) for k in timeline})
    dat = ["second orig multi origfail multifail"]
    for s in seconds:
        o, m = timeline[("original", str(s))], timeline[("multi", str(s))]
        dat.append(f"{s + 0.5} {mean(r['completed_ok'] for r in o):.2f} {mean(r['completed_ok'] for r in m):.2f} "
                   f"{mean(r['failed'] for r in o):.2f} {mean(r['failed'] for r in m):.2f}")
    write("e3.dat", dat)
    peak = max(max(mean(r["completed_ok"] for r in timeline[(v, str(s))]) for s in seconds)
               for v in ("original", "multi"))
    macros["EtresYmax"] = f"{peak * 1.18:.0f}"

    # ---- E4 e E5 ----------------------------------------------------------------
    e4 = rows("e4_reinicio.csv")
    macros["EquatroDiv"] = br(mean(r["divergent_entries"] for r in e4), 1)
    macros["EquatroConv"] = f"{sum(r['converged'] == 'True' for r in e4)}/{len(e4)}"
    conv = [float(r["convergence_s"]) for r in e4 if r["convergence_s"]]
    macros["EquatroTempo"] = br(mean(conv), 2) if conv else "--"
    macros["EquatroTempoMax"] = br(max(conv), 2) if conv else "--"
    macros["EquatroUsers"] = e4[0]["users_total"]
    macros["EquatroMudou"] = e4[0]["changed_while_down"]
    e5 = group(rows("e5_offline.csv"), "version")
    for v, tag in (("original", "Orig"), ("multi", "Multi")):
        g = e5[(v,)]
        macros[f"EcincoEnt{tag}"] = br(mean(r["delivered_ok"] for r in g), 0)
        macros[f"EcincoTaxa{tag}"] = br(mean(r["delivery_rate_pct"] for r in g), 0)
        macros[f"EcincoGuard{tag}"] = br(mean(r["stored"] for r in g), 0)
        macros[f"EcincoTaxa{tag}Num"] = f'{mean(r["delivery_rate_pct"] for r in g):.0f}'
    macros["EcincoEnviadas"] = e5[("multi",)][0]["sent"]
    macros["EcincoTempo"] = br(mean(r["fetch_seconds"] for r in e5[("multi",)]) * 1000, 1)

    # ---- E6 ---------------------------------------------------------------------
    e6 = group(rows("e6_cripto.csv"), "operation")
    lines = ["\\begin{tabular}{@{}lrrr@{}}", "\\toprule",
             "Operação & Média (\\textmu s) & Mediana (\\textmu s) & P95 (\\textmu s) \\\\", "\\midrule"]
    for (op,), g in e6.items():
        lines.append(f"{op} & {pm([r['mean_us'] for r in g], 1)} & {br(mean(r['median_us'] for r in g), 1)} & "
                     f"{br(mean(r['p95_us'] for r in g), 1)} \\\\")
        if op.startswith("verificar"):
            macros["EseisVerif"] = br(mean(r["mean_us"] for r in g), 0)
        if op.startswith("assinar"):
            macros["EseisAssin"] = br(mean(r["mean_us"] for r in g), 0)
        if op.startswith("cifrar"):
            macros["EseisCifra"] = br(mean(r["mean_us"] for r in g), 1)
    lines += ["\\bottomrule", "\\end{tabular}"]
    write("tab_e6.tex", lines)

    write("dados.tex", ["% Gerado por sdzap_melhorado/gerar_dados.py a partir de resultados/*.csv."] +
          [f"\\newcommand{{\\{k}}}{{{v}}}" for k, v in sorted(macros.items())])
    print(json.dumps(macros, ensure_ascii=False, indent=1))


def tag_of(v):
    return "Orig" if v == "original" else "Multi"


def num(u):
    return {10: "Dez", 50: "Cinquenta", 100: "Cem"}.get(u, str(u))


def write(name, lines):
    with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
