$git = "C:\Program Files\Git\cmd\git.exe"

& $git config --global user.name "Omar Pajares Aguirre"
& $git config --global user.email "dfserver1@users.noreply.github.com"

& $git init
& $git add .
& $git commit -m "Initial commit - AuditSide Lite v1.0"
& $git branch -M main
& $git remote add origin https://github.com/dfserver1/AuditSide-Lite.git
& $git push -u origin main
