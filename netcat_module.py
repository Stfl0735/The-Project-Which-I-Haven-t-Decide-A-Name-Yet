import socket
import select
import sys
import os


def nc_io_loop(mysock):
    stdin_fd = sys.stdin.fileno()
    stdin_open = True

    