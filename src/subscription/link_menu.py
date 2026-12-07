"""Interactive recipient selection for the installed sb main menu."""

import re
import sys
import time

import hub


def select_recipients(*, multiple=True):
    now = time.time()
    shares = hub.snapshot()["shares"]
    names = sorted(name for name, share in shares.items() if hub.active(share, now))
    if not names:
        print("当前没有有效订阅。")
        return {}
    options = {str(i): name for i, name in enumerate(names, 1)}
    for number, name in options.items():
        print(f"{number}) {name}")
    prompt = "输入要撤销的编号，多个用空格分隔，回车取消：" if multiple else "输入接收者编号，回车取消："
    raw = input(prompt)
    choices = raw.replace("，", " ").replace(",", " ").split()
    if not multiple and len(choices) > 1:
        raise ValueError("请选择一个接收者")
    selected = {}
    for choice in choices:
        if choice not in options:
            raise ValueError("请输入列表中的编号")
        name = options[choice]
        selected[name] = shares[name]["id"]
    return selected


def configure_direct_domains(show_direct_domains):
    selected = select_recipients(multiple=False)
    if not selected:
        return
    name, grant_id = next(iter(selected.items()))
    print("1) 查看列表\n2) 替换列表\n3) 清空列表\n0) 取消")
    action = input("请选择：").strip()
    if action in ("0", ""):
        return
    if action == "1":
        domains = None
    elif action == "2":
        raw = input("输入域名或 *关键词*，用空格或逗号分隔，回车取消：")
        domains = [domain for domain in re.split(r"[\s,，]+", raw) if domain]
        if not domains:
            return
    elif action == "3":
        domains = []
    else:
        raise ValueError("请选择 0、1、2 或 3")
    show_direct_domains(name, domains, expected_id=grant_id)


def run_menu(list_links, change_links, show_direct_domains):
    if not (hub.state_dir() / "state.json").is_file():
        raise ValueError("本机尚未初始化订阅中心，请在订阅主服务器上打开此菜单")
    while True:
        print("\n订阅链接管理\n1) 查看全部订阅链接\n2) 新增订阅链接\n3) 撤销订阅链接"
              "\n4) 配置直连域名\n0) 返回主菜单")
        try:
            choice = input("请选择：").strip()
            if choice in ("0", ""):
                return 0
            if choice == "1":
                list_links(None, None)
            elif choice == "2":
                name = input("接收者名称（回车取消）：").strip()
                if not name:
                    continue
                value = input("有效天数（回车表示长期）：").strip()
                if value and (not value.isascii() or not value.isdecimal()):
                    raise ValueError("有效天数须为正整数")
                days = int(value) if value else None
                if days is not None and days < 1:
                    raise ValueError("有效天数须为正整数")
                change_links("add", [name], days)
            elif choice == "3":
                selected = select_recipients()
                if selected:
                    print("将撤销：" + "、".join(selected))
                    if input("确认撤销并移除这些人的节点账号？[y/N] ").strip().lower() in ("y", "yes"):
                        change_links("del", list(selected), expected_ids=selected)
            elif choice == "4":
                configure_direct_domains(show_direct_domains)
            else:
                print("请选择 0、1、2、3 或 4。")
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
