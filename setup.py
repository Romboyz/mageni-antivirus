"""
Setup de Mageni Antivirus pour installation via pip.
"""

from setuptools import setup, find_packages
import os

# Lit le README pour la description longue
def read_readme():
    readme_path = os.path.join(os.path.dirname(__file__), "README.md")
    if os.path.exists(readme_path):
        with open(readme_path, 'r', encoding='utf-8') as f:
            return f.read()
    return "Mageni Antivirus - Protection professionnelle"

# Lit les dépendances depuis requirements.txt
def read_requirements():
    req_path = os.path.join(os.path.dirname(__file__), "requirements.txt")
    requirements = []
    if os.path.exists(req_path):
        with open(req_path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    requirements.append(line)
    return requirements


setup(
    name="mageni-antivirus",
    version="1.0.0",
    author="Mageni Team",
    description="Antivirus professionnel en Python",
    long_description=read_readme(),
    long_description_content_type="text/markdown",
    url="https://github.com/mageni/antivirus",
    
    packages=find_packages(exclude=["tests", "tests.*", "venv", "venv.*"]),
    py_modules=["mageni", "config"],
    
    python_requires=">=3.10",
    install_requires=read_requirements(),
    
    entry_points={
        "console_scripts": [
            "mageni=mageni:main",
        ],
    },
    
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: End Users/Desktop",
        "Topic :: Security",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Operating System :: Microsoft :: Windows",
        "License :: OSI Approved :: MIT License",
    ],
    
    include_package_data=True,
    zip_safe=False,
)