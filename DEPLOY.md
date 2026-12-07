Make sure that build and twine are installed in the venv.

Build the package:
```
python -mbuild
```

Publish the package:
```
twine upload -r local dist/ipguide-0.2.0-*
```
