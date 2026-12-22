"""Unit and adversarial tests for the mechanical shell parser and inline Python AST inspector."""
from __future__ import annotations

import unittest

from policy_guard.shell_ast import MAX_COMMAND_LENGTH, parse_shell


class TestShellAstParser(unittest.TestCase):
    def test_parses_simple_command_and_flags(self) -> None:
        res = parse_shell("ls -la src")
        self.assertTrue(res.ok)
        self.assertEqual(len(res.segments), 1)
        seg = res.segments[0]
        self.assertEqual(seg.program, "ls")
        self.assertEqual(seg.args, ("-la", "src"))
        self.assertEqual(seg.depth, 0)

    def test_parses_pipelines_and_lists(self) -> None:
        res = parse_shell("grep -n main src/app.py | sort && echo done || true; pwd &\nwhoami")
        self.assertTrue(res.ok)
        programs = [s.program for s in res.segments]
        self.assertEqual(programs, ["grep", "sort", "echo", "true", "pwd", "whoami"])
        self.assertEqual(res.segments[0].pipeline_id, res.segments[1].pipeline_id)
        self.assertNotEqual(res.segments[1].pipeline_id, res.segments[2].pipeline_id)

    def test_parses_subshell_recursively(self) -> None:
        res = parse_shell("(cd sub && cat .env)")
        self.assertTrue(res.ok)
        self.assertEqual([(s.program, s.depth, s.origin) for s in res.segments], [("cd", 1, "subshell"), ("cat", 1, "subshell")])

    def test_parses_command_substitution_and_backticks(self) -> None:
        res_dollar = parse_shell('echo "token=$(cat .env)"')
        self.assertTrue(res_dollar.ok)
        self.assertIn("cat", [s.program for s in res_dollar.segments])
        cat_seg = next(s for s in res_dollar.segments if s.program == "cat")
        self.assertEqual(cat_seg.origin, "substitution")
        self.assertEqual(cat_seg.args, (".env",))

        res_bt = parse_shell("echo `head .env`")
        self.assertTrue(res_bt.ok)
        head_seg = next(s for s in res_bt.segments if s.program == "head")
        self.assertEqual(head_seg.origin, "backtick")
        self.assertEqual(head_seg.args, (".env",))

    def test_ignores_single_quoted_and_escaped_substitutions(self) -> None:
        for cmd in ("echo '$(cat .env)'", 'echo "\\$(cat .env)"', 'echo "\\`cat .env\\`"'):
            res = parse_shell(cmd)
            self.assertTrue(res.ok, cmd)
            self.assertEqual([s.program for s in res.segments], ["echo"], cmd)

    def test_nested_command_substitutions_and_param_default(self) -> None:
        res = parse_shell('echo "a $(echo "$(cat .env)") ${x:-$(head secrets.yaml)}"')
        self.assertTrue(res.ok)
        programs = [s.program for s in res.segments]
        self.assertIn("cat", programs)
        self.assertIn("head", programs)

    def test_arithmetic_vs_embedded_substitution(self) -> None:
        clean = parse_shell('echo "$((1 + 2))"')
        self.assertTrue(clean.ok)
        self.assertEqual([s.program for s in clean.segments], ["echo"])

        nested = parse_shell('echo "$(( $(cat .env) + 1 ))"')
        self.assertTrue(nested.ok)
        self.assertIn("cat", [s.program for s in nested.segments])

    def test_case_statement_inside_substitution_parses(self) -> None:
        res = parse_shell('x="$(case a in a) git push;; esac)"')
        self.assertTrue(res.ok)
        self.assertIn("git", [s.program for s in res.segments])

    def test_redirects_read_write_append_and_input_only_substitution(self) -> None:
        res = parse_shell("cat < input.txt > out.txt 2>>err.log 2>&1")
        self.assertTrue(res.ok)
        redirs = res.segments[0].redirects
        self.assertEqual([(r.operator, r.target, r.kind) for r in redirs], [
            ("<", "input.txt", "read"),
            (">", "out.txt", "write"),
            (">>", "err.log", "append"),
            (">&", "1", "fd"),
        ])

        input_sub = parse_shell('echo "$(<.env)"')
        self.assertTrue(input_sub.ok)
        all_redirs = [r for s in input_sub.segments for r in s.redirects]
        self.assertTrue(any(r.kind == "read" and r.target == ".env" for r in all_redirs))

    def test_unwraps_wrapper_chains(self) -> None:
        res = parse_shell("FOO=bar env -i sudo -u root timeout 10 nohup nice -n 5 command cat .env")
        self.assertTrue(res.ok)
        seg = res.segments[0]
        self.assertEqual(seg.program, "cat")
        self.assertEqual(seg.args, (".env",))
        self.assertEqual(seg.wrappers, ("env", "sudo", "timeout", "nohup", "nice", "command"))
        self.assertEqual(seg.env_assignments, (("FOO", "bar"),))

    def test_env_split_string_and_xargs_and_eval_recursive(self) -> None:
        res_env = parse_shell('env -S "cat .env"')
        self.assertTrue(res_env.ok)
        self.assertIn("cat", [s.program for s in res_env.segments])

        res_xargs = parse_shell("xargs -I{} -a .env echo {}")
        self.assertTrue(res_xargs.ok)
        self.assertIn(".env", res_xargs.segments[0].extracted_paths)

        res_eval = parse_shell('eval "cat .env"')
        self.assertTrue(res_eval.ok)
        self.assertIn("cat", [s.program for s in res_eval.segments])

        res_eval_dyn = parse_shell('eval "$PAYLOAD"')
        self.assertTrue(res_eval_dyn.ok)
        self.assertIn("eval_indirection", res_eval_dyn.obfuscation_flags)

    def test_shell_dash_c_variants_recursive(self) -> None:
        for cmd in ('sh -c "cat .env"', "bash -lc 'cat .env'", "bash -co errexit 'cat .env'", "sh -c -- 'cat .env'"):
            res = parse_shell(cmd)
            self.assertTrue(res.ok, cmd)
            cat_segs = [s for s in res.segments if s.program == "cat" and s.origin == "shell_c"]
            self.assertEqual(len(cat_segs), 1, cmd)
            self.assertEqual(cat_segs[0].args, (".env",), cmd)

    def test_quote_splitting_and_escape_and_ansi_c_unwrapping(self) -> None:
        res_split = parse_shell("c''at .e'n'v")
        self.assertTrue(res_split.ok)
        self.assertEqual(res_split.segments[0].program, "cat")
        self.assertEqual(res_split.segments[0].args, (".env",))
        self.assertIn("split_quote_obfuscation", res_split.obfuscation_flags)

        res_esc = parse_shell(r"\c\a\t .env")
        self.assertTrue(res_esc.ok)
        self.assertEqual(res_esc.segments[0].program, "cat")

        res_ansi = parse_shell(r"$'\x63\x61\x74' .env")
        self.assertTrue(res_ansi.ok)
        self.assertEqual(res_ansi.segments[0].program, "cat")
        self.assertIn("ansi_c_escape_obfuscation", res_ansi.obfuscation_flags)

    def test_ifs_manipulation_and_local_var_propagation(self) -> None:
        res_ifs = parse_shell("cat${IFS}.env")
        self.assertTrue(res_ifs.ok)
        self.assertIn("ifs_manipulation", res_ifs.obfuscation_flags)
        self.assertEqual(res_ifs.segments[0].program, "cat")
        self.assertEqual(res_ifs.segments[0].args, (".env",))

        res_var = parse_shell("TARGET=.env; cat $TARGET")
        self.assertTrue(res_var.ok)
        cat_seg = next(s for s in res_var.segments if s.program == "cat")
        self.assertEqual(cat_seg.args, (".env",))

        res_dyn = parse_shell("$UNKNOWN_CMD .env")
        self.assertTrue(res_dyn.ok)
        self.assertTrue(res_dyn.segments[0].dynamic_command)
        self.assertIn("dynamic_command_expansion", res_dyn.obfuscation_flags)

    def test_heredoc_quoted_vs_unquoted_vs_piped_to_shell(self) -> None:
        benign = parse_shell("cat > note.md <<'EOF'\n$(git push)\ncat .env\nEOF\necho ok")
        self.assertTrue(benign.ok)
        self.assertEqual([s.program for s in benign.segments], ["cat", "echo"])

        expanded = parse_shell("cat <<EOF\nhello $(cat .env)\nEOF")
        self.assertTrue(expanded.ok)
        self.assertIn("cat", [s.program for s in expanded.segments if s.depth == 1])

        piped_shell = parse_shell("cat <<'EOF' | sh\ncat .env\nEOF")
        self.assertTrue(piped_shell.ok)
        self.assertIn("pipe_to_shell", piped_shell.obfuscation_flags)
        self.assertTrue(any(s.program == "cat" and s.origin == "heredoc" for s in piped_shell.segments))

        comment_fake_heredoc = parse_shell("echo hi # <<EOF\ncat .env")
        self.assertTrue(comment_fake_heredoc.ok)
        self.assertEqual([s.program for s in comment_fake_heredoc.segments], ["echo", "cat"])

    def test_pipe_to_shell_and_base64_decode_detection(self) -> None:
        res = parse_shell("echo Y2F0IC5lbnY= | base64 -d | bash")
        self.assertTrue(res.ok)
        self.assertIn("pipe_to_shell", res.obfuscation_flags)
        self.assertIn("encoded_payload_execution", res.obfuscation_flags)

    def test_process_substitution_extracted(self) -> None:
        res = parse_shell("diff <(cat README.md) <(cat .env)")
        self.assertTrue(res.ok)
        self.assertIn("process_substitution", res.obfuscation_flags)
        self.assertTrue(any(s.program == "cat" and s.args == (".env",) for s in res.segments))

    def test_python_inline_ast_inspection(self) -> None:
        safe = parse_shell('python3 -c "print(1 + 2)"')
        self.assertTrue(safe.ok)
        self.assertFalse(safe.segments[0].python_network_access)
        self.assertEqual(safe.obfuscation_flags, ())

        concat_secret = parse_shell('python3 -c "print(open(\'.\' + \'env\').read())"')
        self.assertTrue(concat_secret.ok)
        self.assertIn(".env", concat_secret.segments[0].extracted_paths)

        subproc = parse_shell('python3 -c "import subprocess; subprocess.run([\'git\', \'push\'])"')
        self.assertTrue(subproc.ok)
        self.assertTrue(any(s.program == "git" and "push" in s.args for s in subproc.segments))

        dyn_exec = parse_shell('python3 -c "exec(\'print(1)\')"')
        self.assertTrue(dyn_exec.ok)
        self.assertIn("python_dynamic_exec", dyn_exec.obfuscation_flags)

        net = parse_shell('python3 -c "import urllib.request; urllib.request.urlopen(\'https://example.com\')"')
        self.assertTrue(net.ok)
        self.assertTrue(net.segments[0].python_network_access)

        bad_py = parse_shell('python3 -c "def broken(:"')
        self.assertFalse(bad_py.ok)
        self.assertIn("python_inline_syntax_error", bad_py.parse_errors)

    def test_fails_closed_on_malformed_and_extreme_inputs(self) -> None:
        malformed_cases = [
            ("", "empty_or_invalid_command"),
            ("   \t\n  ", "empty_or_invalid_command"),
            ("cat .env\x00extra", "null_byte_in_command"),
            ("a" * (MAX_COMMAND_LENGTH + 1), "command_exceeds_max_length"),
            ("cat 'unclosed", "unclosed_single_quote"),
            ('cat "unclosed', "unclosed_double_quote"),
            ("cat $'unclosed", "unclosed_ansi_c_quote"),
            ("echo $(cat .env", "unclosed_command_substitution"),
            ("echo `cat .env", "unclosed_backtick"),
            ("(cat README.md", "unbalanced_subshell"),
            ("cat README.md)", "unbalanced_close_paren"),
            ("echo ${UNCLOSED", "unclosed_parameter_expansion"),
            ("cat <<EOF\nhello\n", "unclosed_heredoc:EOF"),
            ("((((((echo deep))))))", "max_nesting_depth_exceeded"),
            ("cat >", "dangling_redirect:>"),
            ("find . -exec cat .env", "unterminated_find_exec"),
        ]
        for cmd, expected_err in malformed_cases:
            res = parse_shell(cmd)
            self.assertFalse(res.ok, f"Expected parse error for {cmd!r}")
            self.assertIn(expected_err, res.parse_errors, f"For {cmd!r}, got {res.parse_errors}")

    def test_sed_awk_find_exec_and_parameter_expansion_extraction(self) -> None:
        sed_r = parse_shell("sed 'r .env' README.md")
        self.assertTrue(sed_r.ok)
        self.assertIn(".env", sed_r.segments[0].extracted_paths)

        sed_w = parse_shell("sed 'w /tmp/out' README.md")
        self.assertTrue(sed_w.ok)
        self.assertIn("/tmp/out", sed_w.segments[0].extracted_writes)

        awk_get = parse_shell('awk \'BEGIN{while((getline l < ".env")>0)print l}\'')
        self.assertTrue(awk_get.ok)
        self.assertIn(".env", awk_get.segments[0].extracted_paths)

        awk_sys = parse_shell('awk \'BEGIN{system("cat .env")}\'')
        self.assertTrue(awk_sys.ok)
        self.assertIn("cat", [s.program for s in awk_sys.segments])

        find_ex = parse_shell(r"find . -exec cat .env \;")
        self.assertTrue(find_ex.ok)
        self.assertTrue(any(s.program == "cat" and s.origin == "find_exec" and s.args == (".env",) for s in find_ex.segments))

        for cmd in ("cat ${x:-.env}", "cat .e${empty}nv", "cat ${x-.env}", "cat ${x:=.env}", "cat ${x//y/.env}", "cat ${HOME:-.env}"):
            res = parse_shell(cmd)
            self.assertTrue(res.ok, cmd)
            self.assertIn(".env", res.segments[0].expanded_arg_candidates, cmd)
            self.assertTrue(res.segments[0].has_unresolved_param_expansion, cmd)


if __name__ == "__main__":
    unittest.main()
