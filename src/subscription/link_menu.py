"""Interactive recipient selection for the installed sb main menu."""

import sys
import time

import hub


def select_recipients():
    now = time.time()
    shares = hub.snapshot()["shares"]
    names = sorted(name for name, share in shares.items() if hub.active(share, now))
    if not names:
        print("当前没有可撤销的有效订阅。")
        return {}
    options = {str(i): name for i, name in enumerate(names, 1)}
    for number, name in options.items():
        print(f"{number}) {name}")
    raw = input("输入要撤销的编号，多个用空格分隔，回车取消：")
    choices = raw.replace("，", " ").replace(",", " ").split()
    selected = {}
    for choice in choices:
        if choice not in options:
            raise ValueError("请输入列表中的编号")
        name = options[choice]
        selected[name] = shares[name]["id"]
    return selected


def run_menu(list_links, change_links):
    if not (hub.state_dir() / "state.json").is_file():
        raise ValueError("本机尚未初始化订阅中心，请在订阅主服务器上打开此菜单")
    while True:
        print("\n订阅链接管理\n1) 查看全部订阅链接\n2) 新增订阅链接\n3) 撤销订阅链接\n0) 返回主菜单")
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
            else:
                print("请选择 0、1、2 或 3。")
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
