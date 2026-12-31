"""Hide 18 realistic bugs in copies of three well-known Flask apps and see which ones DevGuard finds.

git clone --depth 1 https://github.com/pallets/flask
git clone --depth 1 https://github.com/miguelgrinberg/flasky
git clone --depth 1 https://github.com/miguelgrinberg/microblog
python benchmarks/real_apps.py FOLDER            # the folder that holds the three clones

Install each app's requirements in its own environment and name its Python in TUTORIAL_PYTHON,
FLASKY_PYTHON and MICROBLOG_PYTHON. No app gets any DevGuard setting. Everything runs on copies.
"""
import os
import shutil
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from devguard import sandbox
from devguard.scan import scan

SQL, CMD, CODE, PATH, XSS, ACCESS = ("sql-injection", "command-injection", "code-injection", "path-traversal",
                                     "cross-site-scripting", "broken-access-control")
# app: (folder, [(file, function, bug type, original code, code with the bug)])
APPS = {
    "TUTORIAL": ("flask/examples/tutorial", [
        ("flaskr/auth.py", "login", SQL, '"SELECT * FROM user WHERE username = ?", (username,)',
         'f"SELECT * FROM user WHERE username = \'{username}\'"'),
        ("flaskr/blog.py", "create", SQL,
         '"INSERT INTO post (title, body, author_id) VALUES (?, ?, ?)",\n                (title, body, g.user["id"]),',
         '"INSERT INTO post (title, body, author_id) VALUES (\'%s\', \'%s\', %d)" % (title, body, g.user["id"])'),
        ("flaskr/blog.py", "update", SQL, '"UPDATE post SET title = ?, body = ? WHERE id = ?", (title, body, id)',
         '"UPDATE post SET title = \'" + title + "\', body = ? WHERE id = ?", (body, id)'),
        ("flaskr/blog.py", "index", SQL, '" ORDER BY created DESC"',
         '" ORDER BY " + request.args.get("sort", "created DESC")'),
        ("flaskr/blog.py", "update", ACCESS, "post = get_post(id)\n", "post = get_post(id, check_author=False)\n"),
        ("flaskr/blog.py", "delete", ACCESS, "    get_post(id)\n    db = get_db()",
         "    get_post(id, check_author=False)\n    db = get_db()"),
    ]),
    "MICROBLOG": ("microblog", [
        ("app/main/routes.py", "explore", SQL, "sa.select(Post).order_by(Post.timestamp.desc())",
         "sa.select(Post).order_by(sa.text(request.args.get('sort', 'timestamp')))"),
        ("app/main/routes.py", "user_popup", XSS, "return render_template('user_popup.html', user=user, form=form)",
         "return '<div>' + user.username + '<p>' + request.args.get('note', '') + '</p></div>'"),
        ("app/main/routes.py", "export_posts", CMD, "        current_user.launch_task(",
         "        import os\n        os.system('mkdir -p exports/' + request.args.get('folder', 'new'))\n"
         "        current_user.launch_task("),
        ("app/main/routes.py", "send_message", SQL, "    form = MessageForm()\n",
         "    form = MessageForm()\n    db.session.execute(sa.text("
         "f\"SELECT count(*) FROM post WHERE body LIKE '%{form.message.data}%'\"))\n"),
        ("app/main/routes.py", "edit_profile", PATH, "        form.username.data = current_user.username\n",
         "        import os\n        form.username.data = current_user.username\n"
         "        if 'template' in request.args:\n"
         "            return open(os.path.join('app/templates', request.args['template'])).read()\n"),
        ("app/main/routes.py", "message", ACCESS, "@bp.route('/export_posts')\n",
         "@bp.route('/message/<int:id>')\n@login_required\ndef message(id):\n"
         "    return {'text': db.get_or_404(Message, id).body}\n\n\n@bp.route('/export_posts')\n"),
        ("app/api/users.py", "update_user", CODE, "    user.from_dict(data, new_user=False)",
         "    data['about_me'] = eval(str(data.get('about_me')))\n    user.from_dict(data, new_user=False)"),
    ]),
    "FLASKY": ("flasky", [
        ("app/main/views.py", "user", SQL, "User.query.filter_by(username=username).first_or_404()\n    page",
         "User.query.filter(db.text(f\"username = '{username}'\")).first_or_404()\n    page"),
        ("app/main/views.py", "edit_profile", XSS, "        return redirect(url_for('.user', username=current_user.username))",
         "        return f'<p>Saved. You now live in {form.location.data}.</p>'"),
        ("app/main/views.py", "edit", ACCESS, "    if current_user != post.author and \\\n"
         "            not current_user.can(Permission.ADMIN):\n        abort(403)\n", ""),
        ("app/auth/views.py", "change_password", CMD, "            flash('Your password has been updated.')",
         "            import os\n            os.system('echo changed ' + request.form.get('reason', '') + ' >> log.txt')"),
        ("app/api/posts.py", "get_posts", SQL, "Post.query.paginate(",
         "Post.query.order_by(db.text(request.args.get('sort', 'id'))).paginate("),
    ]),
}


def check(folder, name):
    where, bugs = APPS[name]
    python = os.environ.get(f"{name}_PYTHON", sys.executable)
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "app"
        shutil.copytree(Path(folder) / where, copy, ignore=sandbox.IGNORE)
        for path, _, _, old, new in bugs:
            text = (copy / path).read_text(encoding="utf-8")
            assert text.count(old) >= 1, f"{path} has changed: {old}"
            (copy / path).write_text(text.replace(old, new, 1), encoding="utf-8")
        files = sorted({bug[0] for bug in bugs})
        flagged = {(f.path, f.function, f.category) for f in scan(copy, files)}
        started = time.monotonic()
        results = sandbox.attack(copy, {"attack": {"python": python}}, files=files)
    return name, bugs, flagged, results, time.monotonic() - started


def main(folder):
    print("| App | Function | Bug | Scanners | Attacks |\n|---|---|---|---|---|")
    found, total, false, pages, reached = [0, 0], 0, [0, 0], 0, 0
    with ThreadPoolExecutor(1) as pool:
        for name, bugs, flagged, results, seconds in pool.map(lambda n: check(folder, n), APPS):
            real = {bug[:3] for bug in bugs}
            worked = {(r["path"], r["function"], r["category"]) for r in results if r["outcome"] == "worked"}
            for bug in bugs:
                total += 1
                hits = [bug[:3] in flagged, bug[:3] in worked]
                found = [n + h for n, h in zip(found, hits)]
                print(f"| {name.title()} | {bug[1]} | {bug[2]} | {' | '.join('found' if h else 'missed' for h in hits)} |")
            false = [false[0] + len(flagged - real), false[1] + len(worked - real)]
            functions = {(r["path"], r["function"]) for r in results}
            pages += len(functions)
            reached += len(functions - {(r["path"], r["function"]) for r in results
                                        if r.get("why") == "no request reached this function"})
            print(f"{name}: {seconds:.0f} s; other: {sorted(flagged - real)} {sorted(worked - real)}", file=sys.stderr)
    print(f"\nFound: scanners {found[0]}, attacks {found[1]} of {total}. "
          f"Other warnings: scanners {false[0]}, attacks {false[1]}. Page functions reached: {reached} of {pages}.")


if __name__ == "__main__":
    main(sys.argv[1])
