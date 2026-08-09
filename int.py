from scapy.all import get_if_list, get_if_addr


for interface in get_if_list():
    try:
        print(interface, "->", get_if_addr(interface))
    except:
        print(interface)