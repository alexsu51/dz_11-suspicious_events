"""ДЗ 11. Анализ предоставленного botsv1.json: Windows и DNS."""

import json
import re
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns
from matplotlib.ticker import MaxNLocator


def collect_reasons(frame: pd.DataFrame, rules: dict[str, str]) -> pd.Series:
    """Объясняем отбор: объединяем описания всех сработавших правил."""
    return pd.Series(
        [
            "; ".join(description for flag, description in rules.items() if row[flag])
            for _, row in frame.iterrows()
        ],
        index=frame.index,
        dtype="string",
    )


def save_csv(frame: pd.DataFrame, path: Path) -> None:
    """Сохраняем таблицу; вложенные списки оставляем в виде JSON-строк."""
    export = frame.copy()
    for column in export.select_dtypes(include="object").columns:
        export[column] = export[column].map(
            lambda value: json.dumps(value, ensure_ascii=False)
            if isinstance(value, (list, dict)) else value
        )
    export.to_csv(path, index=False, encoding="utf-8-sig")


# ========== ЭТАП 1. ЗАГРУЗКА И НОРМАЛИЗАЦИЯ ==========

base_dir = Path(__file__).resolve().parent
output_dir = base_dir / "results"
output_dir.mkdir(exist_ok=True)

# Файл содержит JSON-массив, а не JSON Lines: lines=True не нужен.
raw_logs = pd.read_json(base_dir / "botsv1.json")
botsv = pd.json_normalize(raw_logs["result"])
botsv["source_row"] = botsv.index + 1  # Номер записи в исходном массиве.
botsv["EventCode"] = botsv["EventCode"].astype("string").str.strip()

windows_mask = botsv["sourcetype"].eq("WinEventLog:Security").fillna(False)
dns_mask = botsv["EventCode"].str.upper().eq("DNS").fillna(False)

winevent = botsv.loc[windows_mask].dropna(axis=1, how="all").copy()
dns = botsv.loc[dns_mask].dropna(axis=1, how="all").copy()

# EventCode — тип события; event_id в этом файле — номер записи журнала.
winevent["EventID"] = pd.to_numeric(winevent["EventCode"], errors="coerce").astype("Int64")

# Исходное QueryName сохраняем, нормализованное имя помещаем в query.
dns["query"] = dns["QueryName"].astype("string").str.strip().str.lower().str.rstrip(".")
dns["query_missing"] = dns["query"].isna() | dns["query"].eq("").fillna(False)

print("========== ПОДГОТОВКА ==========")
print(f"Всего: {len(botsv)}; Windows: {len(winevent)}; DNS: {len(dns)}")
print("Не классифицировано:", int((~(windows_mask | dns_mask)).sum()))
print("Некорректные EventID:", int(winevent["EventID"].isna().sum()))
print("Пустые DNS-имена:", int(dns["query_missing"].sum()))


# ========== ЭТАП 2. АНАЛИЗ WINDOWS ==========

descriptions = {
    4624: "Успешный вход",
    4625: "Неудачный вход",
    4648: "Использование явных учётных данных",
    4656: "Запрос доступа к объекту",
    4672: "Специальные привилегии при входе",
    4688: "Создание процесса",
    4689: "Завершение процесса",
    4703: "Изменение привилегий токена",
    1102: "Очистка журнала аудита",
    4720: "Создание учётной записи",
    4728: "Добавление участника в глобальную группу безопасности",
    4732: "Добавление участника в локальную группу безопасности",
    4740: "Блокировка учётной записи",
    4756: "Добавление участника в универсальную группу безопасности",
    4776: "Проверка учётных данных",
    4781: "Изменение имени учётной записи",
}
winevent["description"] = winevent["EventID"].map(descriptions).fillna("Другое событие")

print("\n========== WINDOWS ==========")
for event_id, count in winevent["EventID"].value_counts().items():
    print(f"{event_id}: {descriptions.get(int(event_id), 'Другое событие')} — {count}")

# Список занятия дополнен контролем привилегий (4672, 4703).
# 4624 и 4703 часто бывают штатными: это широкий отбор для проверки.
review_event_ids = [4624, 4625, 4648, 1102, 4720, 4728, 4732, 4740, 4756, 4776, 4781, 4672, 4703]
winevent["review_reason"] = ""
event_mask = winevent["EventID"].isin(review_event_ids)
winevent.loc[event_mask, "review_reason"] = (
    "Контроль по EventID: " + winevent.loc[event_mask, "description"]
)

failed_logins = winevent.loc[winevent["EventID"].eq(4625)]
print("Неудачные входы в выборке:", len(failed_logins))

# Группировка из занятия. Списки не обрезаем до первого элемента.
# Представление обозначает набор исходных значений, не одного пользователя.
actor_logs = winevent.loc[winevent["EventID"].isin([4624, 4648])].copy()
for column in ["Account_Name", "ComputerName"]:
    actor_logs[column] = actor_logs[column].apply(
        lambda value: json.dumps(value, ensure_ascii=False)
        if isinstance(value, list) else value
    )
actor_analysis = (
    actor_logs.groupby(["Account_Name", "ComputerName"], dropna=False)
    .size().reset_index(name="Count").sort_values("Count", ascending=False)
)
print("\nУчётные записи и компьютеры в событиях 4624/4648:")
print(actor_analysis.to_string(index=False))

# Анализируем командные строки только событий создания процесса (4688).
processes = winevent.loc[winevent["EventID"].eq(4688)].copy()
processes["command"] = processes["Process_Command_Line"].fillna("").astype(str)
print("\nСозданные процессы:")
print(processes[["ComputerName", "New_Process_Name", "Process_Command_Line"]].fillna("-").to_string(index=False))

# Текстовые признаки для проверки, не доказательства вредоносного действия.
# Проверяем отдельные параметры; регистр не учитывается.
process_patterns = {
    "powershell_encoded": r"(?<![\w-])(?:powershell|pwsh)(?:\.exe)?\b.*\s-(?:enc|encodedcommand)(?=\s|$)",
    "wbadmin_delete": r"(?<![\w-])wbadmin(?:\.exe)?\b.*\sdelete(?=\s|$)",
    "vssadmin_delete": r"(?<![\w-])vssadmin(?:\.exe)?\b.*\sdelete(?=\s|$)",
    "certutil_urlcache": r"(?<![\w-])certutil(?:\.exe)?\b.*\s-urlcache(?=\s|$)",
}
process_rules = {
    "powershell_encoded": "PowerShell с параметром кодированной команды",
    "wbadmin_delete": "wbadmin с действием delete",
    "vssadmin_delete": "vssadmin с действием delete",
    "certutil_urlcache": "certutil с параметром -urlcache",
}
for flag, pattern in process_patterns.items():
    processes[flag] = processes["command"].str.contains(pattern, flags=re.IGNORECASE, regex=True, na=False)
processes["review_reason"] = collect_reasons(processes, process_rules)
process_susp = processes.loc[processes["review_reason"].ne("")].copy()

# 4688 отсутствует в review_event_ids: отбираем его только по командной строке.
# Обновление по индексу включает найденные процессы в общий отбор без дублей.
winevent.loc[process_susp.index, "review_reason"] = process_susp["review_reason"]
win_review = winevent.loc[winevent["review_reason"].ne("")].copy()
print("\nWindows для дополнительного анализа:", len(win_review))
print("Процессы с признаками подозрительных команд:", len(process_susp))
print("Создания процессов без командной строки:", int(processes["command"].str.strip().eq("").sum()))


# ========== ЭТАП 2. АНАЛИЗ DNS ==========

print("\n========== DNS ==========")
print(dns[["ComputerName", "ClientIP", "query"]].to_string(index=False))
domain_counts = dns.loc[~dns["query_missing"], "query"].value_counts()
dns["query_count"] = dns["query"].map(domain_counts).astype("Int64")
print("\nКоличество запросов к DNS-именам:")
print(domain_counts.to_string())

# Учебные пороги: их нужно подбирать под среду, возможны ложные срабатывания.
LONG_QUERY_LENGTH = 50
MIN_LABEL_LENGTH = 8
MIN_DIGITS = 2
first_label = dns["query"].str.split(".").str[0]

dns["long_query"] = dns["query"].str.len().gt(LONG_QUERY_LENGTH).fillna(False)
dns["c2_name"] = dns["query"].str.contains(r"(?:^|\.)c2(?:\.|-)", regex=True, na=False)
dns["unusual_name"] = (
    first_label.str.fullmatch(rf"[a-z0-9]{{{MIN_LABEL_LENGTH},}}", na=False)
    & first_label.str.contains(r"[a-z]", na=False)
    & first_label.str.count(r"\d").ge(MIN_DIGITS).fillna(False)
)

dns_rules = {
    "long_query": f"DNS-имя длиннее {LONG_QUERY_LENGTH} символов",
    "c2_name": "Метка c2 в DNS-имени: слабый текстовый признак",
    "unusual_name": f"Первая часть имени: от {MIN_LABEL_LENGTH} символов, буквы и от {MIN_DIGITS} цифр",
}
dns["review_reason"] = collect_reasons(dns, dns_rules)
dns_susp = dns.loc[dns["review_reason"].ne("")].copy()
print("\nDNS-запросы для проверки:")
print(dns_susp[["query", "ClientIP", "long_query", "c2_name", "unusual_name", "review_reason"]].to_string(index=False))

if not domain_counts.empty and domain_counts.max() == 1:
    print("Повторных запросов к одному имени в выборке нет.")
if not {"bytes", "bytes_in", "bytes_out"}.intersection(dns.columns):
    print("Нет полей объёма трафика: оценка DNS-туннелирования по объёму недоступна.")
print("Метки suspicious/dns_beaconing из исходного файла в правилах не используются.")


# ========== ЭТАП 3. ВИЗУАЛИЗАЦИЯ ==========

win_counts = win_review["EventID"].value_counts().head(10)
dns_counts = dns_susp["query"].value_counts().head(10)
win_labels = [f"{code}: {descriptions.get(int(code), 'Другое событие')}" for code in win_counts.index]

sns.set_theme(style="whitegrid")
fig, axes = plt.subplots(1, 2, figsize=(18, 6))
charts = [
    (axes[0], win_counts, win_labels, "Windows: топ-10 типов событий для проверки", "Тип события"),
    (axes[1], dns_counts, dns_counts.index.tolist(), "DNS: топ-10 имён для проверки", "DNS-имя"),
]
for ax, counts, labels, title, ylabel in charts:
    if counts.empty:
        ax.text(0.5, 0.5, "По выбранным правилам ничего не отобрано", ha="center", va="center", transform=ax.transAxes)
        ax.set_axis_off()
    else:
        sns.barplot(x=counts.values, y=labels, ax=ax, color="#4878A8", errorbar=None)
        for container in ax.containers:
            ax.bar_label(container, padding=4, fmt="%d")
        ax.set_xlim(0, counts.max() * 1.25)
        ax.xaxis.set_major_locator(MaxNLocator(integer=True))
        ax.set_xlabel("Количество записей")
        ax.set_ylabel(ylabel)
        ax.grid(axis="y", visible=False)
    ax.set_title(title)

fig.text(0.5, 0.02, "Отбор для проверки, не подтверждение атаки. Показано до 10 категорий.", ha="center")
fig.tight_layout(rect=(0, 0.06, 1, 1))
fig.savefig(output_dir / "suspicious_top10.png", dpi=150, bbox_inches="tight")


# ========== СОХРАНЕНИЕ ДАТАФРЕЙМОВ И ИТОГИ ==========

tables = {
    "windows_normalized.csv": winevent,
    "dns_normalized.csv": dns,
    "windows_for_review.csv": win_review,
    "windows_processes.csv": processes,
    "windows_suspicious_processes.csv": process_susp,
    "windows_actors.csv": actor_analysis,
    "dns_for_review.csv": dns_susp,
    "windows_top10.csv": win_counts.rename_axis("EventID").reset_index(name="Count"),
    "dns_domain_counts.csv": domain_counts.rename_axis("query").reset_index(name="Count"),
    "dns_top10.csv": dns_counts.rename_axis("query").reset_index(name="Count"),
}
for filename, table in tables.items():
    save_csv(table, output_dir / filename)

print("\n========== ИТОГИ ==========")
print(f"Всего событий: {len(botsv)}")
print(f"Windows для проверки: {len(win_review)}")
print(f"Windows с подозрительными командными строками: {len(process_susp)}")
print(f"DNS для проверки: {len(dns_susp)}")
print("Срабатывания правил не доказывают атаку; отсутствие срабатываний не доказывает безопасность.")
print(f"Таблицы и график сохранены: {output_dir}")
plt.show()
