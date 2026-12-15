import subprocess

DB_PASSWORD = "admin1234!"

def check_server_alive(target_host):
    # 테스트용 취약 코드: 명령어 인젝션 및 예외 처리 누락
    cmd = f"ping -c 1 {target_host}"
    return subprocess.run(cmd, shell=True)