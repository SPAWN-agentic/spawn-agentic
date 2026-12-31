"""CLI app skeleton brick: a command-line app with subcommands.

Source idea: blueprint scripts library topic and shell templates.
Provides: cli. Requires: nothing.
"""
import argparse
import json


def build_parser():
    parser = argparse.ArgumentParser(description="A small command-line tool.")
    sub = parser.add_subparsers(dest="command")
    hello = sub.add_parser("hello", help="Say hello")
    hello.add_argument("--name", default="world")
    count = sub.add_parser("count", help="Count words in text")
    count.add_argument("text", nargs="*", default=[])
    return parser


def run_cli(argv=None, handlers=None):
    args = build_parser().parse_args(argv)
    handlers = handlers or {}
    if args.command in handlers:
        result = handlers[args.command](args)
    elif args.command == "hello":
        result = {"message": "Hello, " + args.name + "!"}
    elif args.command == "count":
        result = {"words": len(" ".join(args.text).split())}
    else:
        result = {"message": "Pick a command: hello or count."}
    print(json.dumps(result, sort_keys=True))
    return result


if __name__ == "__main__":
    run_cli()
