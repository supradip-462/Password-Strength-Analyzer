# cli.py
# Command line version of the Password Strength Analyzer
# Run: python cli.py -p "yourpassword"
# Or:  python cli.py --generate
# Supradip Bhattacharjee | THX-JUL2726-337

import argparse
import getpass
import analyzer
import database


def print_line(char="-", length=55):
    print(char * length)


def print_results(result, username=None):
    print()
    print_line("=")
    print("     PASSWORD STRENGTH ANALYSIS")
    print_line("=")
    print(f"  Length          : {result['length']} characters")
    print(f"  Entropy         : {result['entropy']} bits")
    print(f"  Est. Crack Time : {result['crack_time']}")
    print(f"  Score           : {result['score']} / 100")
    print(f"  Strength        : {result['rating']}")
    print(f"  Breach Check    : {'FOUND IN LEAKED LIST (change this now!)' if result['is_leaked'] else 'Not found - good'}")
    print_line()

    print("  Complexity Breakdown:")
    checks = result["complexity"]
    status = lambda v: "✓" if v else "✗"
    print(f"    {status(checks['length_ok'])}  12+ characters")
    print(f"    {status(checks['lowercase'])}  Lowercase letters")
    print(f"    {status(checks['uppercase'])}  Uppercase letters")
    print(f"    {status(checks['digits'])}  Numbers")
    print(f"    {status(checks['symbols'])}  Special characters")
    print_line()

    if result["patterns"]:
        print("  Weak patterns detected:")
        for p in result["patterns"]:
            print(f"    ! {p}")
        print_line()

    print("  Tips to improve:")
    for tip in result["tips"]:
        print(f"    > {tip}")
    print_line()

    print("  Stronger alternatives:")
    for i, s in enumerate(result["suggestions"], 1):
        print(f"    {i}. [{s['type']}]")
        print(f"       {s['password']}  ({s['entropy']} bits)")
    print_line()

    # database check
    if username:
        print(f"  Checking reuse for user '{username}'...")
        reused = database.is_password_reused(username, password_to_check)
        if reused:
            print("  Result: Password was used before - REJECTED by policy.")
        else:
            success, msg = database.save_password(username, password_to_check)
            print(f"  Result: {'Saved.' if success else 'Error - ' + msg}")
        print_line()

    print_line("=")
    print()


def main():
    parser = argparse.ArgumentParser(
        description="Password Strength Analyzer - Thiranex Cyber Security Project"
    )
    parser.add_argument("-p", "--password", type=str, help="Password to analyze")
    parser.add_argument("-u", "--username", type=str, help="Username (for DB reuse check)")
    parser.add_argument("-g", "--generate", action="store_true", help="Just generate strong passwords")
    args = parser.parse_args()

    if args.generate:
        print("\n  Generating strong passwords...\n")
        suggestions = analyzer.suggest_passwords()
        for i, s in enumerate(suggestions, 1):
            print(f"  {i}. {s['password']}")
            print(f"     Type: {s['type']}")
            print(f"     Entropy: {s['entropy']} bits\n")
        return

    pwd = args.password
    if not pwd:
        pwd = getpass.getpass("Enter password to analyze: ")

    result = analyzer.analyze(pwd)

    # need this for the username block inside print_results
    global password_to_check
    password_to_check = pwd

    print_results(result, username=args.username)


if __name__ == "__main__":
    main()
