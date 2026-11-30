#!/usr/bin/env python3
"""ALLSEER KISA U-01..U-67 CSV risk scorer and Before/After comparator."""

import argparse
import csv
import json
import sys
from pathlib import Path

# 2026 KISA ChkList metadata: code -> (default_name, importance: H/M/L)
KISA_META = {
    "U-01": ("root 계정 원격 접속 제한", "H"),
    "U-02": ("비밀번호 관리정책 설정", "H"),
    "U-03": ("계정 잠금 임계값 설정", "H"),
    "U-04": ("비밀번호 파일 보호", "H"),
    "U-05": ("root 이외의 UID가 '0' 금지", "H"),
    "U-06": ("사용자 계정 su 기능 제한", "H"),
    "U-07": ("불필요한 계정 제거", "L"),
    "U-08": ("관리자 그룹에 최소한의 계정 포함", "M"),
    "U-09": ("계정이 존재하지 않는 GID 금지", "L"),
    "U-10": ("동일한 UID 금지", "M"),
    "U-11": ("사용자 Shell 점검", "L"),
    "U-12": ("세션 종료 시간 설정", "L"),
    "U-13": ("안전한 비밀번호 암호화 알고리즘 사용", "M"),
    "U-14": ("root 홈, 패스 디렉터리 권한 및 패스 설정", "H"),
    "U-15": ("파일 및 디렉터리 소유자 설정", "H"),
    "U-16": ("/etc/passwd 파일 소유자 및 권한 설정", "H"),
    "U-17": ("시스템 시작 스크립트 권한 설정", "H"),
    "U-18": ("/etc/shadow 파일 소유자 및 권한 설정", "H"),
    "U-19": ("/etc/hosts 파일 소유자 및 권한 설정", "H"),
    "U-20": ("/etc/(x)inetd.conf 파일 소유자 및 권한 설정", "H"),
    "U-21": ("/etc/(r)syslog.conf 파일 소유자 및 권한 설정", "H"),
    "U-22": ("/etc/services 파일 소유자 및 권한 설정", "H"),
    "U-23": ("SUID, SGID, Sticky bit 설정 파일 점검", "H"),
    "U-24": ("사용자, 시스템 환경변수 파일 소유자 및 권한 설정", "H"),
    "U-25": ("world writable 파일 점검", "H"),
    "U-26": ("/dev에 존재하지 않는 device 파일 점검", "H"),
    "U-27": ("$HOME/.rhosts, hosts.equiv 사용 금지", "H"),
    "U-28": ("접속 IP 및 포트 제한", "H"),
    "U-29": ("hosts.lpd 파일 소유자 및 권한 설정", "L"),
    "U-30": ("UMASK 설정 관리", "M"),
    "U-31": ("홈 디렉터리 소유자 및 권한 설정", "M"),
    "U-32": ("홈 디렉터리로 지정한 디렉터리의 존재 관리", "M"),
    "U-33": ("숨겨진 파일 및 디렉터리 검색 및 제거", "L"),
    "U-34": ("Finger 서비스 비활성화", "H"),
    "U-35": ("공유 서비스에 대한 익명 접근 제한 설정", "H"),
    "U-36": ("r 계열 서비스 비활성화", "H"),
    "U-37": ("crontab 설정파일 권한 설정 미흡", "H"),
    "U-38": ("DoS 공격에 취약한 서비스 비활성화", "H"),
    "U-39": ("불필요한 NFS 서비스 비활성화", "H"),
    "U-40": ("NFS 접근 통제", "H"),
    "U-41": ("불필요한 automountd 제거", "H"),
    "U-42": ("불필요한 RPC 서비스 비활성화", "H"),
    "U-43": ("NIS, NIS+ 점검", "H"),
    "U-44": ("tftp, talk 서비스 비활성화", "H"),
    "U-45": ("메일 서비스 버전 점검", "H"),
    "U-46": ("일반 사용자의 메일 서비스 실행 방지", "H"),
    "U-47": ("스팸 메일 릴레이 제한", "H"),
    "U-48": ("expn, vrfy 명령어 제한", "M"),
    "U-49": ("DNS 보안 버전 패치", "H"),
    "U-50": ("DNS Zone Transfer 설정", "H"),
    "U-51": ("DNS 서비스의 취약한 동적 업데이트 설정 금지", "M"),
    "U-52": ("Telnet 서비스 비활성화", "M"),
    "U-53": ("FTP 서비스 정보 노출 제한", "L"),
    "U-54": ("암호화되지 않는 FTP 서비스 비활성화", "M"),
    "U-55": ("FTP 계정 Shell 제한", "M"),
    "U-56": ("FTP 서비스 접근 제어 설정", "L"),
    "U-57": ("Ftpusers 파일 설정", "M"),
    "U-58": ("불필요한 SNMP 서비스 구동 점검", "M"),
    "U-59": ("안전한 SNMP 버전 사용", "H"),
    "U-60": ("SNMP Community String 복잡성 설정", "M"),
    "U-61": ("SNMP Access Control 설정", "H"),
    "U-62": ("로그인 시 경고 메시지 설정", "L"),
    "U-63": ("sudo 명령어 접근 관리", "M"),
    "U-64": ("주기적 보안 패치 및 벤더 권고사항 적용", "H"),
    "U-65": ("NTP 및 시각 동기화 설정", "M"),
    "U-66": ("정책에 따른 시스템 로깅 설정", "M"),
    "U-67": ("로그 디렉터리 소유자 및 권한 설정", "M"),
}

IMPORTANCE_SCORE = {"H": 3.0, "M": 2.0, "L": 1.0}
IMPORTANCE_KOR = {"H": "상", "M": "중", "L": "하"}
STATUS_FACTOR = {"취약": 1.0, "확인필요": 0.5, "양호": 0.0, "N/A": 0.0}
ASSET_WEIGHTS = {"db": 3.0, "web": 2.0, "ftps": 1.0, "ftp": 1.0, "default": 1.0}


def normalize_importance(raw_level: str, code: str) -> str:
    val = (raw_level or "").strip().upper()
    if val in ("H", "상", "HIGH"):
        return "H"
    if val in ("M", "중", "MEDIUM"):
        return "M"
    if val in ("L", "하", "LOW"):
        return "L"
    return KISA_META.get(code, ("", "M"))[1]


def normalize_status(raw_status: str) -> str:
    val = (raw_status or "").strip()
    upper = val.upper()
    mapping = {
        "PASS": "양호",
        "Y": "양호",
        "양호": "양호",
        "FAIL": "취약",
        "VULN": "취약",
        "VULNERABLE": "취약",
        "REVIEW": "확인필요",
        "수동확인": "확인필요",
        "해당없음": "N/A",
        "대상없음": "N/A",
        "N": "취약",
        "취약": "취약",
        "WARN": "확인필요",
        "P": "확인필요",
        "확인필요": "확인필요",
        "N/A": "N/A",
        "NA": "N/A",
    }
    if upper not in mapping and val not in mapping:
        raise ValueError(f"알 수 없는 진단 결과: {raw_status!r}")
    return mapping.get(upper, mapping.get(val))


def load_csv_rows(csv_path: Path, asset_weight: float, scope: str):
    items = []
    with csv_path.open(encoding="utf-8-sig", newline="", errors="replace") as fh:
        reader = csv.reader(fh)
        for row in reader:
            if not row:
                continue
            code = row[0].strip().upper()
            if not code.startswith("U-") or code == "항목":
                continue
            if scope == "u49-67":
                try:
                    num = int(code.split("-")[1])
                except (IndexError, ValueError):
                    continue
                if num < 49 or num > 67:
                    continue
            default_name = KISA_META.get(code, ("", "M"))[0]
            name = row[1].strip() if len(row) > 1 and row[1].strip() else default_name
            imp_code = normalize_importance(row[2] if len(row) > 2 else "", code)
            status = normalize_status(row[3] if len(row) > 3 else "")
            reason = row[4].strip() if len(row) > 4 else ""

            base_imp = IMPORTANCE_SCORE[imp_code]
            factor = STATUS_FACTOR[status]
            raw_risk = round(base_imp * factor, 2)
            weighted_risk = round(raw_risk * asset_weight, 2)
            max_weighted = round(base_imp * asset_weight, 2) if status != "N/A" else 0.0

            items.append(
                {
                    "code": code,
                    "name": name,
                    "importance_code": imp_code,
                    "importance": IMPORTANCE_KOR[imp_code],
                    "status": status,
                    "reason": reason,
                    "base_score": base_imp,
                    "raw_risk": raw_risk,
                    "weighted_risk": weighted_risk,
                    "risk_grade": "높음" if weighted_risk >= 6 else "보통" if weighted_risk >= 3 else "낮음" if weighted_risk > 0 else "위험 없음",
                    "remediation_candidate": status == "취약",
                    "max_weighted": max_weighted,
                }
            )
    expected = {c for c in KISA_META if scope == "all" or int(c[2:]) >= 49}
    codes = [it["code"] for it in items]
    if len(codes) != len(set(codes)) or set(codes) != expected:
        raise ValueError(f"진단 범위 오류: 누락={sorted(expected-set(codes))}, 초과={sorted(set(codes)-expected)}, 중복={sorted({c for c in codes if codes.count(c)>1})}")
    return sorted(items, key=lambda x: (-x["weighted_risk"], x["code"]))


def summarize(items):
    counts = {"양호": 0, "취약": 0, "확인필요": 0, "N/A": 0}
    total_risk = 0.0
    max_risk = 0.0
    for it in items:
        counts[it["status"]] = counts.get(it["status"], 0) + 1
        total_risk += it["weighted_risk"]
        max_risk += it["max_weighted"]
    risk_pct = round((total_risk / max_risk) * 100, 1) if max_risk > 0 else 0.0
    security_score = round(100.0 - risk_pct, 1)
    return {
        "total_items": len(items),
        "counts": counts,
        "total_weighted_risk": round(total_risk, 2),
        "max_weighted_risk": round(max_risk, 2),
        "risk_index_100": risk_pct,
        "security_score_100": security_score,
    }


def print_single_report(items, summary, asset_label: str, asset_weight: float, top_n: int):
    print("==========================================================================")
    print(f" [ALLSEER] 위험 점수 분석 결과 | 자산: {asset_label} (가중치 {asset_weight:.1f})")
    print("==========================================================================")
    c = summary["counts"]
    print(
        f" 전체 항목: {summary['total_items']}개 | "
        f"양호 {c['양호']} | 취약 {c['취약']} | 확인필요 {c['확인필요']} | N/A {c['N/A']}"
    )
    print(
        f" 가중 위험 점수: {summary['total_weighted_risk']:.2f} / {summary['max_weighted_risk']:.2f} "
        f"(위험지수 {summary['risk_index_100']:.1f}점 / 보안안전도 {summary['security_score_100']:.1f}점)"
    )
    print("--------------------------------------------------------------------------")

    risky = [it for it in items if it["weighted_risk"] > 0]
    risky.sort(key=lambda x: (-x["weighted_risk"], x["code"]))

    if not risky:
        print(" 위험 점수 발생 항목 없음 (전체 양호 또는 해당없음)")
    else:
        print(f" 우선 조치 순위 (상위 {min(top_n, len(risky))}개 / 총 {len(risky)}개 위험 항목):")
        print(" 코드 | 중요도 | 상태     | 위험점수 | 항목명")
        print(" -----+--------+----------+----------+-----------------------------------")
        for it in risky[:top_n]:
            print(
                f" {it['code']} | {it['importance']:^6} | {it['status']:<6} | "
                f"{it['weighted_risk']:>8.2f} | {it['name']}"
            )
    print("==========================================================================")


def print_compare_report(before_items, after_items, asset_label: str, asset_weight: float):
    b_sum = summarize(before_items)
    a_sum = summarize(after_items)
    delta_risk = round(b_sum["total_weighted_risk"] - a_sum["total_weighted_risk"], 2)
    reduction_pct = (
        round((delta_risk / b_sum["total_weighted_risk"]) * 100, 1)
        if b_sum["total_weighted_risk"] > 0
        else 0.0
    )

    print("==========================================================================")
    print(f" [ALLSEER] 조치 전/후 위험 점수 비교 | 자산: {asset_label} (가중치 {asset_weight:.1f})")
    print("==========================================================================")
    bc, ac = b_sum["counts"], a_sum["counts"]
    print(f" 조치 전 : 취약 {bc['취약']:>2} | 확인필요 {bc['확인필요']:>2} | 양호 {bc['양호']:>2} | 위험점수 {b_sum['total_weighted_risk']:>6.2f} (보안안전도 {b_sum['security_score_100']:>5.1f}점)")
    print(f" 조치 후 : 취약 {ac['취약']:>2} | 확인필요 {ac['확인필요']:>2} | 양호 {ac['양호']:>2} | 위험점수 {a_sum['total_weighted_risk']:>6.2f} (보안안전도 {a_sum['security_score_100']:>5.1f}점)")
    print(f" 개선 효과: 위험점수 -{delta_risk:.2f} (감소율 {reduction_pct:.1f}%)")
    print("--------------------------------------------------------------------------")

    after_map = {it["code"]: it for it in after_items}
    changed = []
    for b in before_items:
        a = after_map.get(b["code"])
        if not a:
            continue
        if b["status"] != a["status"] or b["weighted_risk"] != a["weighted_risk"]:
            changed.append((b, a))

    if changed:
        print(" 상태 변화 항목:")
        for b, a in changed:
            print(
                f"  - {b['code']} {b['name']}: "
                f"{b['status']}({b['weighted_risk']:.2f}) -> {a['status']}({a['weighted_risk']:.2f})"
            )
    else:
        print(" 상태 변화 항목 없음")
    print("==========================================================================")
    return {
        "before": b_sum,
        "after": a_sum,
        "risk_reduction": delta_risk,
        "risk_reduction_pct": reduction_pct,
        "changed_count": len(changed),
    }


def export_normalized_csv(items, out_csv: Path, asset_weight: float):
    with out_csv.open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["항목", "항목명", "중요도", "결과", "원점수", "가중치", "위험점수", "위험등급", "조치검토대상", "요약"])
        for it in items:
            w.writerow(
                [
                    it["code"],
                    it["name"],
                    it["importance"],
                    it["status"],
                    it["raw_risk"],
                    asset_weight,
                    it["weighted_risk"],
                    it["risk_grade"],
                    "예" if it["remediation_candidate"] else "아니오",
                    it["reason"],
                ]
            )


def main():
    parser = argparse.ArgumentParser(description="ALLSEER KISA U-01..U-67 Risk Scorer")
    parser.add_argument("csv_file", nargs="?", help="Input CSV path (single analysis mode)")
    parser.add_argument("--compare", nargs=2, metavar=("BEFORE_CSV", "AFTER_CSV"), help="Compare before/after CSVs")
    parser.add_argument("--asset", default="default", choices=sorted(ASSET_WEIGHTS.keys()), help="Asset role preset (web=2, db=3, ftps=1.0)")
    parser.add_argument("--weight", type=float, default=None, help="Override asset weight multiplier")
    parser.add_argument("--scope", default="all", choices=["all", "u49-67"], help="Item scope filter")
    parser.add_argument("--top", type=int, default=20, help="Show top N risky items")
    parser.add_argument("--csv-out", type=Path, help="Export scored CSV")
    parser.add_argument("--json-out", type=Path, help="Export JSON summary")
    args = parser.parse_args()

    asset_weight = args.weight if args.weight is not None else ASSET_WEIGHTS[args.asset]

    if asset_weight not in (1.0, 2.0, 3.0):
        parser.error("자산 가중치는 1, 2, 3만 허용합니다")

    if args.compare:
        b_path, a_path = Path(args.compare[0]), Path(args.compare[1])
        b_items = load_csv_rows(b_path, asset_weight, args.scope)
        a_items = load_csv_rows(a_path, asset_weight, args.scope)
        comp = print_compare_report(b_items, a_items, args.asset.upper(), asset_weight)
        if args.csv_out:
            export_normalized_csv(a_items, args.csv_out, asset_weight)
        if args.json_out:
            args.json_out.write_text(
                json.dumps(
                    {"asset": args.asset, "weight": asset_weight, "comparison": comp, "after_items": a_items},
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
        return

    if not args.csv_file:
        parser.error("Provide csv_file or --compare BEFORE_CSV AFTER_CSV")

    items = load_csv_rows(Path(args.csv_file), asset_weight, args.scope)
    summary = summarize(items)
    print_single_report(items, summary, args.asset.upper(), asset_weight, args.top)
    if args.csv_out:
        export_normalized_csv(items, args.csv_out, asset_weight)
    if args.json_out:
        args.json_out.write_text(
            json.dumps({"asset": args.asset, "weight": asset_weight, "summary": summary, "items": items}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )


if __name__ == "__main__":
    main()